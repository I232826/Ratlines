//go:build linux

package mesh

import (
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

type fakeTUN struct {
	out     chan []byte // what the OS sends
	written chan []byte
}

func (f *fakeTUN) File() *os.File { return nil }
func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	p, ok := <-f.out
	if !ok {
		return 0, os.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], p)
	return 1, nil
}
func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		f.written <- append([]byte(nil), b[offset:]...)
	}
	return len(bufs), nil
}
func (f *fakeTUN) MTU() (int, error)        { return 1420, nil }
func (f *fakeTUN) Name() (string, error)    { return "fake", nil }
func (f *fakeTUN) Events() <-chan tun.Event { return nil }
func (f *fakeTUN) Close() error             { return nil }
func (f *fakeTUN) BatchSize() int           { return 1 }

func TestTUNMux(t *testing.T) {
	f := &fakeTUN{out: make(chan []byte, 4), written: make(chan []byte, 4)}
	m := NewTUNMux(f)
	main := m.Port(netip.Prefix{})
	b := m.Port(netip.MustParsePrefix("10.101.0.0/16"))
	go m.Run()
	f.out <- tcpPacket("10.44.0.10", "10.101.0.5")
	f.out <- tcpPacket("10.44.0.10", "10.44.0.1")
	f.out <- tcpPacket("10.44.0.10", "1.1.1.1")
	read := func(d tun.Device) string {
		buf := [][]byte{make([]byte, 2000)}
		sz := []int{0}
		if _, err := d.Read(buf, sz, 0); err != nil {
			t.Fatal(err)
		}
		return netip.AddrFrom4([4]byte(buf[0][16:20])).String()
	}
	if got := read(b); got != "10.101.0.5" {
		t.Fatalf("network b got %s", got)
	}
	if got := read(main); got != "10.44.0.1" {
		t.Fatalf("main got %s", got)
	}
	if got := read(main); got != "1.1.1.1" {
		t.Fatalf("main got %s (internet goes to the first network)", got)
	}
	b.Write([][]byte{tcpPacket("10.101.0.5", "10.101.0.10")}, 0)
	if p := <-f.written; netip.AddrFrom4([4]byte(p[12:16])).String() != "10.101.0.5" {
		t.Fatal("write didn't reach the TUN")
	}
	// Closing a network's port lets its reader go at once (no deadlock
	// when the phone disconnects).
	done := make(chan error, 1)
	go func() { _, err := b.Read([][]byte{make([]byte, 2000)}, []int{0}, 0); done <- err }()
	b.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read after close")
		}
	case <-time.After(time.Second):
		t.Fatal("a closed port's reader stays stuck")
	}
	close(f.out)
}
