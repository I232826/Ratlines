package bluetooth

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// exchange dials b from a and checks bytes flow both ways.
func exchange(t *testing.T, a, b Radio) {
	t.Helper()
	l, err := b.Listen()
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	got := make(chan []byte, 1)
	done := make(chan struct{})
	defer close(done)
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil {
			got <- nil
			return
		}
		c.Write([]byte("pong!"))
		got <- buf
		<-done // keep our end open while the deadline is checked
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := a.Dial(ctx, b.Addr())
	if err != nil {
		t.Fatalf("dial %s: %v", b.Addr(), err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("ping!")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 5)
	if _, err := io.ReadFull(c, reply); err != nil || string(reply) != "pong!" {
		t.Fatalf("reply %q, %v", reply, err)
	}
	if b := <-got; string(b) != "ping!" {
		t.Fatalf("listener got %q", b)
	}
	// Deadlines work (the fd is non-blocking and polled).
	c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := c.Read(reply); err == nil {
		t.Fatal("read past the deadline succeeded")
	} else if ne, ok := err.(net.Error); (!ok || !ne.Timeout()) && !os.IsTimeout(err) {
		t.Fatalf("expected a timeout, got %v", err)
	}
}

func TestSim(t *testing.T) {
	dir := t.TempDir()
	a, err := Open("sim:" + filepath.Join(dir, "a"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Open("sim:" + filepath.Join(dir, "b"))
	exchange(t, a, b)
	if _, err := Open("sim:" + dir + "/../x/y"); err != nil {
		t.Log(err) // a different dir is fine; it just isn't in range
	}
	if _, err := a.Dial(context.Background(), "../etc/passwd"); err == nil {
		t.Fatal("sim dialed a path outside its directory")
	}
}

func TestOpen(t *testing.T) {
	for _, spec := range []string{"", "off"} {
		if r, err := Open(spec); r != nil || err != nil {
			t.Fatalf("%q: %v %v", spec, r, err)
		}
	}
	if _, err := Open("bluetooth-please"); err == nil {
		t.Fatal("nonsense accepted")
	}
	if r, err := Open("auto"); err != nil {
		t.Fatalf("auto must never fail: %v", err)
	} else if r != nil {
		t.Logf("auto found %s", r.Addr())
	}
}
