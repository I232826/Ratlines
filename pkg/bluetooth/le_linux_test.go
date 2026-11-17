//go:build linux

package bluetooth

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"
	"time"
)

func TestAddrRoundTrip(t *testing.T) {
	a, err := parseAddr("00:1A:7D:DA:71:13")
	if err != nil || formatAddr(a) != "00:1A:7D:DA:71:13" || a[0] != 0x00 || reversed(a)[0] != 0x13 {
		t.Fatalf("%v %s %v", a, formatAddr(a), err)
	}
	for _, bad := range []string{"", "00:1A:7D:DA:71", "00:1A:7D:DA:71:1G", "001A7DDA7113", "0:1A:7D:DA:71:13"} {
		if _, err := parseAddr(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestLE uses two real (or virtual) adapters: hci0 dials hci1.
// RATLINES_BT_TEST=1 to run; see testnet/run-bluetooth-hw.sh.
func TestLE(t *testing.T) {
	if os.Getenv("RATLINES_BT_TEST") == "" {
		t.Skip("set RATLINES_BT_TEST=1 with two Bluetooth adapters up")
	}
	a, err := Open("hci0")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open("hci1")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("hci0 %s -> hci1 %s, PSM %#x", a.Addr(), b.Addr(), PSM)
	exchange(t, a, b)

	// Big writes go out as several packets and arrive as one stream.
	l, err := b.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	big := make([]byte, 200_000)
	for i := range big {
		big[i] = byte(i * 7)
	}
	recv := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			recv <- nil
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(60 * time.Second))
		got := make([]byte, len(big))
		_, err = io.ReadFull(c, got)
		if err != nil {
			t.Logf("read: %v", err)
		}
		recv <- got
	}()
	ctx0, cancel0 := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel0()
	c, err := a.Dial(ctx0, b.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start0 := time.Now()
	if _, err := c.Write(big); err != nil {
		t.Fatal(err)
	}
	if got := <-recv; !bytes.Equal(got, big) {
		t.Fatal("200 kB didn't arrive intact")
	}
	t.Logf("200 kB in %v", time.Since(start0).Round(time.Millisecond))

	// Nobody there: fails, and within the context's time.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := a.Dial(ctx, "00:11:22:33:44:55"); err == nil {
		t.Fatal("dialed a device that doesn't exist")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("failed dial took %v", d)
	}
}
