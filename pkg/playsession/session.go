// Package playsession runs one play session inside its container
// (COMPUTE.md): headless gamescope on the host's GPU with the game (Steam's
// gamepad UI by default), its picture taken from PipeWire and encoded on
// the GPU (AV1, or H.264 for players without AV1), served to one player at
// a time over a Unix socket the agent relays. Mouse and keyboard come back
// over the same socket and go into gamescope's X server (XTest), never
// further than this container.
//
// Socket protocol (the agent speaks it for the player):
//
//	player → session: one JSON line {"codecs":["av1","h264"]}, then JSON
//	                  input lines: {"t":"move","x":…,"y":…} (video pixels),
//	                  {"t":"rel","dx":…,"dy":…}, {"t":"btn","b":1,"down":true},
//	                  {"t":"wheel","dy":±1}, {"t":"key","k":"Return","down":true},
//	                  {"t":"text","s":"…"}
//	session → player: one JSON line {"codec","width","height","fps","audio"},
//	                  then frames: 4-byte big-endian length, 1 flag byte,
//	                  the payload. Flag 4: the answer to a {"t":"ping","s":…}
//	                  (its s back). Flag 1: a video keyframe; flag 2: audio
//	                  (one Opus packet, 48 kHz stereo); otherwise a video
//	                  frame (an AV1 temporal unit, or an H.264 access unit
//	                  in Annex B).
package playsession

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	fs      = flag.NewFlagSet("ratlines-play", flag.ExitOnError)
	width   = fs.Int("width", 1920, "picture width")
	height  = fs.Int("height", 1080, "picture height")
	fps     = fs.Int("fps", 60, "frames per second")
	bitrate = fs.Int("bitrate", 20000, "kbit/s")
	sock    = fs.String("socket", "/session/play.sock", "where the agent connects")
)

// Main runs a session (the play image's entrypoint: the agent binary,
// started as ratlines-play).
func Main(args []string) {
	if len(args) > 0 && args[0] == "--keep" {
		rest := args[1:]
		if len(rest) > 0 && rest[0] == "--" {
			rest = rest[1:]
		}
		os.Exit(Keep(rest))
	}
	fs.Parse(args)
	// What happens also goes to the session's folder on the host, which
	// outlives the container: a session that ends at once says why.
	if f, err := os.Create(filepath.Join(filepath.Dir(*sock), "play.log")); err == nil {
		logw = io.MultiWriter(os.Stderr, f)
		log.SetOutput(logw)
	}
	app := fs.Args()
	if len(app) == 0 {
		app = []string{"steam", "-gamepadui"}
	}
	rt := "/tmp/xdg"
	os.MkdirAll(rt, 0o700)
	os.Setenv("XDG_RUNTIME_DIR", rt)
	// GTK loads images through glycin, which opens each in a bubblewrap
	// sandbox of its own; inside the session's sandbox (rootless Podman)
	// that one can't start, and GTK apps (Lutris) abort on their first
	// icon. The session itself is the sandbox: images are decoded in it.
	os.Setenv("GLYCIN_DISABLE_SANDBOX", "i-know-the-risks")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	// A session bus for PipeWire and the game. (Not dbus-run-session: as
	// the container's first process it would swallow the stop signal.)
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		out, err := exec.Command("dbus-daemon", "--session", "--fork", "--print-address=1").Output()
		if err != nil {
			log.Fatalf("dbus-daemon: %v", err)
		}
		os.Setenv("DBUS_SESSION_BUS_ADDRESS", strings.TrimSpace(string(out)))
	}
	go func() {
		<-ctx.Done()
		log.Print("stopping")
		os.Exit(0)
	}()
	// The socket comes first: its owner tells the agent which host user is
	// this container's game user (it hands the controller to it). Players
	// wait until the picture is up.
	os.Remove(*sock)
	ln, err := net.Listen("unix", *sock)
	if err != nil {
		log.Fatal(err)
	}
	os.Chmod(*sock, 0o660)
	go func() { <-ctx.Done(); ln.Close() }()
	for _, c := range [][]string{{"pipewire"}, {"wireplumber"}, {"pipewire-pulse"}} {
		cmd := exec.CommandContext(ctx, c[0], c[1:]...)
		if err := cmd.Start(); err != nil {
			log.Fatalf("%s: %v", c[0], err)
		}
		time.Sleep(time.Second)
	}
	// The game plays into a virtual device; players hear its monitor.
	audio := exec.Command("pactl", "load-module", "module-null-sink", "sink_name=ratlines",
		"sink_properties=device.description=Ratlines").Run() == nil &&
		exec.Command("pactl", "set-default-sink", "ratlines").Run() == nil
	if !audio {
		log.Print("no sound: couldn't make the virtual sound device")
	}
	soundOK = audio
	node, err := startGamescope(ctx, app)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("session up: %dx%d@%d, PipeWire node %d, running %s", *width, *height, *fps, node, strings.Join(app, " "))

	// One player at a time: a new connection takes over, after the old
	// one's encoder has let go of the picture.
	var prevCancel context.CancelFunc
	prevDone := make(chan struct{})
	close(prevDone)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if prevCancel != nil {
			prevCancel()
		}
		<-prevDone
		pctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		prevCancel, prevDone = cancel, done
		go func() {
			defer close(done)
			go func() { <-pctx.Done(); c.Close() }()
			serve(pctx, c, node)
		}()
	}
}

// soundOK: the virtual sound device exists.
var soundOK bool

// logw is where the session's own lines and the game's go.
var logw io.Writer = os.Stderr

var nodeRE = regexp.MustCompile(`stream available on node ID: (\d+)`)

// startGamescope runs the game in headless gamescope and returns the
// PipeWire node of its picture.
func startGamescope(ctx context.Context, app []string) (int, error) {
	// The game draws at the stream's size, and every window (a launcher
	// like Lutris opens a normal one) fills it: nothing small in a black
	// frame.
	w, h := strconv.Itoa(*width), strconv.Itoa(*height)
	// The game's X display and its cookie file, as gamescope hands them to
	// it, for input (xEnv); none from an earlier session.
	os.Remove(xEnvFile)
	// Through Keep: the session lasts while anything the launcher started
	// does, not just its first process.
	self, err := os.Executable()
	if err != nil {
		self = "/usr/local/bin/ratlines-play"
	}
	app = append([]string{self, "--keep", "--"}, app...)
	args := []string{"--backend", "headless", "-W", w, "-H", h, "-w", w, "-h", h, "-r", strconv.Itoa(*fps),
		"--force-windows-fullscreen", "--"}
	cmd := exec.CommandContext(ctx, "gamescope", append(args, app...)...)
	out, err := cmd.StderrPipe()
	if err != nil {
		return 0, err
	}
	cmd.Stdout = logw
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("gamescope: %w", err)
	}
	found := make(chan int, 1)
	go func() {
		s := bufio.NewScanner(out)
		for s.Scan() {
			line := s.Text()
			fmt.Fprintln(logw, line)
			if m := nodeRE.FindStringSubmatch(line); m != nil {
				n, _ := strconv.Atoi(m[1])
				select {
				case found <- n:
				default:
				}
			}
		}
	}()
	go func() {
		cmd.Wait()
		log.Print("the game's compositor ended; session over")
		os.Exit(0)
	}()
	select {
	case n := <-found:
		return n, nil
	case <-time.After(30 * time.Second):
		return 0, errors.New("gamescope published no picture")
	}
}

func hasElement(name string) bool {
	return exec.Command("gst-inspect-1.0", "--exists", name).Run() == nil
}

// pipeline is the encoder for codec, writing frames to stdout in GDP
// (each buffer with its length and flags): a frame leaves the moment it's
// encoded. Tuned for latency: the newest picture only (leaky queue), no
// future references or B-frames, one reference. Measured on an RX 7600:
// no videoconvert (it converted every frame on the CPU: ~50 Mpixel/s, the
// whole limit), and the default preset (target-usage=7 halved the speed).
func pipeline(codec string, node int) []string {
	src := fmt.Sprintf("pipewiresrc path=%d do-timestamp=true keepalive-time=100 ! queue max-size-buffers=1 leaky=downstream ! videorate max-rate=%d drop-only=true ! vapostproc ! video/x-raw(memory:VAMemory),format=NV12", node, *fps)
	gop := *fps * 2
	var enc string
	switch codec {
	case "av1":
		enc = fmt.Sprintf("vaav1enc rate-control=cbr bitrate=%d key-int-max=%d hierarchical-level=1 ref-frames=1 ! av1parse ! video/x-av1,stream-format=obu-stream,alignment=tu", *bitrate, gop)
	default:
		enc = fmt.Sprintf("vah264enc rate-control=cbr bitrate=%d key-int-max=%d b-frames=0 ref-frames=1 aud=true ! h264parse config-interval=-1 ! video/x-h264,stream-format=byte-stream,alignment=au", *bitrate, gop)
	}
	return append([]string{"-q"}, strings.Fields(src+" ! "+enc+" ! gdppay ! fdsink fd=1 sync=false")...)
}

func serve(ctx context.Context, c net.Conn, node int) {
	defer c.Close()
	r := bufio.NewReader(c)
	line, err := r.ReadBytes('\n')
	if err != nil {
		return
	}
	var hello struct {
		Codecs []string `json:"codecs"`
	}
	json.Unmarshal(line, &hello)
	codec := ""
	for _, want := range hello.Codecs {
		if want == "av1" && hasElement("vaav1enc") || want == "h264" && hasElement("vah264enc") {
			codec = want
			break
		}
	}
	if codec == "" {
		fmt.Fprintf(c, `{"error":"no common codec (this GPU encodes: av1=%v h264=%v)"}`+"\n", hasElement("vaav1enc"), hasElement("vah264enc"))
		return
	}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	enc := exec.CommandContext(sctx, "gst-launch-1.0", pipeline(codec, node)...)
	enc.Stderr = os.Stderr
	out, err := enc.StdoutPipe()
	if err != nil {
		return
	}
	if err := enc.Start(); err != nil {
		log.Printf("encoder: %v", err)
		return
	}
	defer enc.Wait()
	pad := openPad()
	if pad != nil {
		defer pad.f.Close()
	}
	hdr, _ := json.Marshal(map[string]any{"codec": codec, "width": *width, "height": *height, "fps": *fps, "audio": soundOK, "pad": pad != nil})
	var wmu sync.Mutex
	if _, err = c.Write(append(hdr, '\n')); err != nil {
		return
	}
	send := func(flag byte, payload []byte) error {
		var h [5]byte
		binary.BigEndian.PutUint32(h[:4], uint32(len(payload)))
		h[4] = flag
		wmu.Lock()
		defer wmu.Unlock()
		c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(h[:]); err != nil {
			return err
		}
		_, err := c.Write(payload)
		return err
	}
	if soundOK {
		go sound(sctx, send)
	}
	log.Printf("player connected (%s)", codec)
	// A player that can show it ("status" among its codecs): what the
	// launcher does while there's nothing to see yet.
	for _, c := range hello.Codecs {
		if c == "status" {
			go watchSetup(sctx, send)
		}
	}
	go input(sctx, r, pad, send)
	err = readGDP(bufio.NewReaderSize(out, 1<<20), func(frame []byte, key bool) error {
		var flag byte
		if key {
			flag = 1
		}
		return send(flag, frame)
	})
	log.Printf("player gone: %v", err)
}

// --- sound

// sound streams the virtual device's monitor as Opus packets (flag 2).
func sound(ctx context.Context, send func(byte, []byte) error) {
	cmd := exec.CommandContext(ctx, "gst-launch-1.0", "-q", "pulsesrc", "device=ratlines.monitor", "buffer-time=20000", "latency-time=10000",
		"!", "audio/x-raw,rate=48000,channels=2", "!", "opusenc", "bitrate=128000", "frame-size=10",
		"!", "gdppay", "!", "fdsink", "fd=1", "sync=false")
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	if err := cmd.Start(); err != nil {
		log.Printf("sound: %v", err)
		return
	}
	defer cmd.Wait()
	err = readGDP(bufio.NewReader(out), func(p []byte, _ bool) error { return send(2, p) })
	if ctx.Err() == nil {
		log.Printf("sound stopped: %v", err)
	}
}

// --- framing

// readGDP reads GStreamer's data protocol (gdppay) and hands out each
// buffer, keyframe or not; caps and events are skipped. The header is 62
// bytes: payload type (big-endian u16 at 4), payload length (u32 at 6),
// buffer flags (u16 at 42; 0x2000 = a delta unit, not a keyframe).
func readGDP(r *bufio.Reader, emit func([]byte, bool) error) error {
	var h [62]byte
	for {
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return err
		}
		if h[0] != 1 {
			return errors.New("gdp: not GDP 1.x")
		}
		typ := binary.BigEndian.Uint16(h[4:])
		n := binary.BigEndian.Uint32(h[6:])
		if n > 64<<20 {
			return errors.New("gdp: payload too large")
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return err
		}
		if typ != 1 { // caps and events
			continue
		}
		key := binary.BigEndian.Uint16(h[42:])&0x2000 == 0
		if err := emit(payload, key); err != nil {
			return err
		}
	}
}

// --- input: into gamescope's X server, nowhere else

// xEnvFile holds the game's DISPLAY and XAUTHORITY (startGamescope).
const xEnvFile = "/tmp/ratlines-x"

// xEnv is the game's X display and cookie file: as the game got them
// (waiting a little for it to start), else the first X socket and none.
func xEnv(ctx context.Context) (display, xauth string) {
	for i := 0; i < 60; i++ {
		if b, err := os.ReadFile(xEnvFile); err == nil {
			lines := strings.SplitN(strings.TrimRight(string(b), "\n"), "\n", 2)
			if lines[0] != "" {
				if len(lines) > 1 {
					xauth = lines[1]
				}
				return lines[0], xauth
			}
		}
		select {
		case <-ctx.Done():
			return xDisplay(), ""
		case <-time.After(500 * time.Millisecond):
		}
	}
	return xDisplay(), os.Getenv("XAUTHORITY")
}

func xDisplay() string {
	ms, _ := filepath.Glob("/tmp/.X11-unix/X*")
	if len(ms) == 0 {
		return ":0"
	}
	return ":" + strings.TrimPrefix(filepath.Base(ms[0]), "X")
}

var keyRE = regexp.MustCompile(`^[A-Za-z0-9_+]{1,32}$`)

func input(ctx context.Context, r *bufio.Reader, pad *padDev, send func(byte, []byte) error) {
	type ev struct {
		T    string  `json:"t"`
		X    float64 `json:"x"`
		Y    float64 `json:"y"`
		DX   float64 `json:"dx"`
		DY   float64 `json:"dy"`
		B    int     `json:"b"`
		Down bool    `json:"down"`
		K    string  `json:"k"`
		S    string  `json:"s"`
	}
	display, xauth := xEnv(ctx)
	log.Printf("input goes to X display %s (cookie: %v)", display, xauth != "")
	run := func(args ...string) {
		cmd := exec.CommandContext(ctx, "xdotool", args...)
		cmd.Env = append(os.Environ(), "DISPLAY="+display, "XAUTHORITY="+xauth)
		if out, err := cmd.CombinedOutput(); err != nil {
			log.Printf("xdotool %s: %v %s", args[0], err, strings.TrimSpace(string(out)))
		}
	}
	// Pointer motion is coalesced (the latest position, at most every 8 ms),
	// but always applied before a click or key, so those land where the
	// pointer is now, not where it was.
	var mu sync.Mutex
	var moveTo *[2]float64
	var rel [2]float64
	// Pointer input goes over one XTEST connection; xdotool (a process per
	// event, too slow under load) only for keys, text, or as a fallback.
	xt, err := dialXTest(display, xauth)
	if err != nil {
		log.Printf("XTEST: %v; falling back to xdotool for the pointer", err)
	}
	flush := func() { // callers hold mu
		m, d := moveTo, rel
		moveTo, rel = nil, [2]float64{}
		if m != nil {
			if xt == nil || xt.moveTo(int(m[0]), int(m[1])) != nil {
				run("mousemove", "--sync", strconv.Itoa(int(m[0])), strconv.Itoa(int(m[1])))
			}
		}
		if d != [2]float64{} {
			if xt == nil || xt.moveBy(int(d[0]), int(d[1])) != nil {
				run("mousemove_relative", "--", strconv.Itoa(int(d[0])), strconv.Itoa(int(d[1])))
			}
		}
	}
	click := func(b int, down bool) { // after any pending move
		mu.Lock()
		defer mu.Unlock()
		flush()
		if xt == nil || xt.button(b, down) != nil {
			run(map[bool]string{true: "mousedown", false: "mouseup"}[down], strconv.Itoa(b))
		}
	}
	go func() {
		t := time.NewTicker(8 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			mu.Lock()
			flush()
			mu.Unlock()
		}
	}()
	act := func(args ...string) { // a click or key: after any pending move
		mu.Lock()
		flush()
		run(args...)
		mu.Unlock()
	}
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return
		}
		var e ev
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		switch e.T {
		case "move":
			mu.Lock()
			moveTo = &[2]float64{e.X, e.Y}
			mu.Unlock()
		case "rel":
			mu.Lock()
			rel[0] += e.DX
			rel[1] += e.DY
			mu.Unlock()
		case "btn":
			if e.B >= 1 && e.B <= 9 {
				click(e.B, e.Down)
			}
		case "wheel":
			b := 5
			if e.DY < 0 {
				b = 4
			}
			click(b, true)
			click(b, false)
		case "key":
			if keyRE.MatchString(e.K) {
				act(map[bool]string{true: "keydown", false: "keyup"}[e.Down], e.K)
			}
		case "text":
			if len(e.S) <= 256 {
				act("type", "--", e.S)
			}
		case "ping": // answered at once: the player measures the round trip
			send(4, []byte(e.S))
		case "pad":
			if pad != nil {
				var p padState
				if json.Unmarshal(line, &p) == nil {
					pad.set(p)
				}
			}
		}
	}
}

// --- the controller: the agent plugged it in on the host and gave its
// event device to this container's game user; writing events to it is
// pressing its buttons.

// padState is a "pad" input line: buttons (bit 0 = A, then B, X, Y, LB,
// RB, View, Menu, Home, L3, R3), sticks -1…1 (y down), triggers 0…1,
// d-pad -1/0/1.
type padState struct {
	Buttons uint32  `json:"buttons"`
	LX      float64 `json:"lx"`
	LY      float64 `json:"ly"`
	RX      float64 `json:"rx"`
	RY      float64 `json:"ry"`
	LT      float64 `json:"lt"`
	RT      float64 `json:"rt"`
	HX      int     `json:"hx"`
	HY      int     `json:"hy"`
}

type padDev struct {
	f    *os.File
	last padState
	init bool
}

var padButtons = []uint16{0x130, 0x131, 0x133, 0x134, 0x136, 0x137, 0x13a, 0x13b, 0x13c, 0x13d, 0x13e}

func openPad() *padDev {
	path := os.Getenv("RATLINES_PAD")
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		log.Printf("controller %s: %v", path, err)
		return nil
	}
	return &padDev{f: f}
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// set writes what changed since the last state, then a sync.
func (p *padDev) set(s padState) {
	var buf []byte
	ev := func(typ, code uint16, val int32) {
		var e [24]byte // struct input_event: timeval (16), type, code, value
		binary.LittleEndian.PutUint16(e[16:], typ)
		binary.LittleEndian.PutUint16(e[18:], code)
		binary.LittleEndian.PutUint32(e[20:], uint32(val))
		buf = append(buf, e[:]...)
	}
	for i, code := range padButtons {
		now, was := s.Buttons&(1<<i) != 0, p.last.Buttons&(1<<i) != 0
		if now != was || !p.init {
			v := int32(0)
			if now {
				v = 1
			}
			ev(1, code, v)
		}
	}
	stick := func(v float64) int32 { return int32(clamp(v, -1, 1) * 32767) }
	trig := func(v float64) int32 { return int32(clamp(v, 0, 1) * 255) }
	axes := []struct {
		code     uint16
		now, was int32
	}{
		{0x00, stick(s.LX), stick(p.last.LX)}, {0x01, stick(s.LY), stick(p.last.LY)},
		{0x03, stick(s.RX), stick(p.last.RX)}, {0x04, stick(s.RY), stick(p.last.RY)},
		{0x02, trig(s.LT), trig(p.last.LT)}, {0x05, trig(s.RT), trig(p.last.RT)},
		{0x10, int32(max(-1, min(1, s.HX))), int32(max(-1, min(1, p.last.HX)))},
		{0x11, int32(max(-1, min(1, s.HY))), int32(max(-1, min(1, p.last.HY)))},
	}
	for _, a := range axes {
		if a.now != a.was || !p.init {
			ev(3, a.code, a.now)
		}
	}
	if len(buf) == 0 {
		return
	}
	ev(0, 0, 0) // SYN_REPORT
	p.f.Write(buf)
	p.last, p.init = s, true
}

// Containerfile builds the play image; the build context holds the agent
// binary as ratlines-play.
//
//go:embed Containerfile
var Containerfile []byte
