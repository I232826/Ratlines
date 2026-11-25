package rshell

import (
	"bytes"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestShellOverFrames(t *testing.T) {
	host, user := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- Serve(host, exec.Command("sh", "-c", `stty size; read x; echo "got $x"; exit 3`)) }()
	w := NewWriter(user)
	w.Resize(100, 40)
	time.Sleep(200 * time.Millisecond)
	w.Write([]byte("hello\r"))
	var out bytes.Buffer
	code := -1
	user.SetReadDeadline(time.Now().Add(5 * time.Second))
	for code < 0 {
		typ, p, err := Read(user)
		if err != nil {
			t.Fatalf("read: %v (so far %q)", err, out.String())
		}
		switch typ {
		case FrameData:
			out.Write(p)
		case FrameExit:
			code = int(p[0])
		}
	}
	if code != 3 || !strings.Contains(out.String(), "got hello") {
		t.Fatalf("exit %d, output %q", code, out.String())
	}
	if !strings.Contains(out.String(), "40 100") && !strings.Contains(out.String(), "24 80") {
		t.Fatalf("no window size in %q", out.String())
	}
	<-done
}
