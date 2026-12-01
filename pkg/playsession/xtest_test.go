package playsession

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// xauthFile writes an Xauthority file with one cookie per display number.
func xauthFile(t *testing.T, cookies map[string][]byte) string {
	var b bytes.Buffer
	field := func(f []byte) {
		binary.Write(&b, binary.BigEndian, uint16(len(f)))
		b.Write(f)
	}
	for num, c := range cookies {
		binary.Write(&b, binary.BigEndian, uint16(256)) // FamilyLocal
		field([]byte("box"))
		field([]byte(num))
		field([]byte("MIT-MAGIC-COOKIE-1"))
		field(c)
	}
	p := filepath.Join(t.TempDir(), "xauth")
	os.WriteFile(p, b.Bytes(), 0o600)
	return p
}

// fakeX answers like an X server that takes only cookie, with XTEST.
func fakeX(t *testing.T, num string, cookie []byte) {
	xSocketDir = t.TempDir()
	l, err := net.Listen("unix", filepath.Join(xSocketDir, "X"+num))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var h [12]byte
				if _, err := io.ReadFull(c, h[:]); err != nil {
					return
				}
				nl, dl := int(binary.LittleEndian.Uint16(h[6:])), int(binary.LittleEndian.Uint16(h[8:]))
				rest := make([]byte, nl+pad4(nl)+dl+pad4(dl))
				io.ReadFull(c, rest)
				name, data := string(rest[:nl]), rest[nl+pad4(nl):nl+pad4(nl)+dl]
				if name != "MIT-MAGIC-COOKIE-1" || !bytes.Equal(data, cookie) {
					reason := "Authorization required"
					rep := make([]byte, 8+len(reason)+pad4(len(reason)))
					rep[1] = byte(len(reason))
					binary.LittleEndian.PutUint16(rep[6:], uint16((len(rep)-8)/4))
					copy(rep[8:], reason)
					c.Write(rep)
					return
				}
				body := make([]byte, 40) // no vendor, no formats, one root
				binary.LittleEndian.PutUint32(body[32:], 0x2a)
				hdr := []byte{1, 0, 11, 0, 0, 0, 0, 0}
				binary.LittleEndian.PutUint16(hdr[6:], uint16(len(body)/4))
				c.Write(append(hdr, body...))
				req := make([]byte, 16) // QueryExtension "XTEST"
				io.ReadFull(c, req)
				rep := make([]byte, 32)
				rep[0], rep[8], rep[9] = 1, 1, 140
				c.Write(rep)
				io.Copy(io.Discard, c)
			}()
		}
	}()
}

// gamescope's X server takes a cookie: input brings it, and gets in.
func TestXTestWithCookie(t *testing.T) {
	cookie := []byte("0123456789abcdef")
	fakeX(t, "1", cookie)
	xauth := xauthFile(t, map[string][]byte{"0": []byte("wrong-display---"), "1": cookie})
	if n, d := xCookie(xauth, "1"); n != "MIT-MAGIC-COOKIE-1" || !bytes.Equal(d, cookie) {
		t.Fatalf("cookie for :1: %q %q", n, d)
	}
	x, err := dialXTest(":1", xauth)
	if err != nil {
		t.Fatalf("with the cookie: %v", err)
	}
	if x.opcode != 140 || x.root != 0x2a {
		t.Fatalf("setup misread: %+v", x)
	}
	if _, err := dialXTest(":1", ""); err == nil {
		t.Fatal("got in without the cookie")
	}
	if _, err := dialXTest(":1", xauthFile(t, map[string][]byte{"1": []byte("nope-nope-nope--")})); err == nil {
		t.Fatal("got in with a wrong cookie")
	}
}
