package playsession

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
)

// xtest is one connection to the game's X server, sending synthetic
// pointer input with the XTEST extension: microseconds per event, where
// starting an xdotool process per event made input lag behind under load.
type xtest struct {
	mu     sync.Mutex
	c      net.Conn
	opcode byte
	root   uint32
}

const (
	xButtonPress   = 4
	xButtonRelease = 5
	xMotionNotify  = 6
)

func pad4(n int) int { return (4 - n%4) % 4 }

// xSocketDir is where X servers' sockets are.
var xSocketDir = "/tmp/.X11-unix"

// xCookie reads the MIT-MAGIC-COOKIE-1 for display number num from an
// Xauthority file (the one for that display, else the first such cookie).
func xCookie(path, num string) (name string, data []byte) {
	b, err := os.ReadFile(path)
	if path == "" || err != nil {
		return "", nil
	}
	field := func() ([]byte, bool) {
		if len(b) < 2 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+n {
			return nil, false
		}
		f := b[2 : 2+n]
		b = b[2+n:]
		return f, true
	}
	var first []byte
	for len(b) >= 2 {
		b = b[2:]         // family
		_, ok1 := field() // address
		number, ok2 := field()
		n, ok3 := field()
		d, ok4 := field()
		if !(ok1 && ok2 && ok3 && ok4) {
			break
		}
		if string(n) != "MIT-MAGIC-COOKIE-1" {
			continue
		}
		if string(number) == num {
			return string(n), d
		}
		if first == nil {
			first = d
		}
	}
	if first != nil {
		return "MIT-MAGIC-COOKIE-1", first
	}
	return "", nil
}

// dialXTest connects to display ":N" (its Unix socket) and finds XTEST.
// xauth is the X server's cookie file ("" if it takes none).
func dialXTest(display, xauth string) (*xtest, error) {
	num := strings.TrimPrefix(strings.SplitN(display, ".", 2)[0], ":")
	c, err := net.Dial("unix", xSocketDir+"/X"+num)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*xtest, error) { c.Close(); return nil, err }
	// Connection setup, little-endian, with the cookie if there is one.
	authName, authData := xCookie(xauth, num)
	setup := make([]byte, 12, 12+len(authName)+pad4(len(authName))+len(authData)+pad4(len(authData)))
	setup[0], setup[2] = 'l', 11
	binary.LittleEndian.PutUint16(setup[6:], uint16(len(authName)))
	binary.LittleEndian.PutUint16(setup[8:], uint16(len(authData)))
	setup = append(setup, authName...)
	setup = append(setup, make([]byte, pad4(len(authName)))...)
	setup = append(setup, authData...)
	setup = append(setup, make([]byte, pad4(len(authData)))...)
	if _, err := c.Write(setup); err != nil {
		return fail(err)
	}
	r := bufio.NewReader(c)
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return fail(err)
	}
	more := int(binary.LittleEndian.Uint16(hdr[6:])) * 4
	body := make([]byte, more)
	if _, err := io.ReadFull(r, body); err != nil {
		return fail(err)
	}
	if hdr[0] != 1 {
		return fail(fmt.Errorf("x11: setup refused: %q", body))
	}
	// body: release, id base, id mask, motion buffer (16), vendor length
	// (2), max request (2), screens (1), formats (1), 10 more bytes; then
	// the vendor string (padded), the formats (8 bytes each), the screens.
	vlen := int(binary.LittleEndian.Uint16(body[16:]))
	nformats := int(body[21])
	off := 32 + vlen + pad4(vlen) + 8*nformats
	if len(body) < off+4 {
		return fail(errors.New("x11: short setup"))
	}
	x := &xtest{c: c, root: binary.LittleEndian.Uint32(body[off:])}
	// QueryExtension "XTEST".
	name := "XTEST"
	req := make([]byte, 8+len(name)+pad4(len(name)))
	req[0] = 98
	binary.LittleEndian.PutUint16(req[2:], uint16(len(req)/4))
	binary.LittleEndian.PutUint16(req[4:], uint16(len(name)))
	copy(req[8:], name)
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	for {
		var rep [32]byte
		if _, err := io.ReadFull(r, rep[:]); err != nil {
			return fail(err)
		}
		if rep[0] != 1 { // an event or error: not our reply
			continue
		}
		if rep[8] == 0 {
			return fail(errors.New("x11: no XTEST extension"))
		}
		x.opcode = rep[9]
		break
	}
	// Events and errors are of no interest; keep the socket drained.
	go io.Copy(io.Discard, r)
	return x, nil
}

// fake sends one XTestFakeInput request.
func (x *xtest) fake(typ, detail byte, rx, ry int16) error {
	var req [36]byte
	req[0] = x.opcode
	req[1] = 2 // X_XTestFakeInput
	binary.LittleEndian.PutUint16(req[2:], 9)
	req[4] = typ
	req[5] = detail
	binary.LittleEndian.PutUint32(req[12:], x.root) // root window (motion)
	binary.LittleEndian.PutUint16(req[24:], uint16(rx))
	binary.LittleEndian.PutUint16(req[26:], uint16(ry))
	x.mu.Lock()
	defer x.mu.Unlock()
	_, err := x.c.Write(req[:])
	return err
}

func (x *xtest) moveTo(px, py int) error { return x.fake(xMotionNotify, 0, int16(px), int16(py)) }
func (x *xtest) moveBy(dx, dy int) error { return x.fake(xMotionNotify, 1, int16(dx), int16(dy)) }
func (x *xtest) button(b int, down bool) error {
	t := byte(xButtonRelease)
	if down {
		t = xButtonPress
	}
	return x.fake(t, byte(b), 0, 0)
}
