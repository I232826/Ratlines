package agent

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestReachErr(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close() // nothing listens there now
	c := http.Client{Timeout: 2 * time.Second}
	_, err := c.Get("http://" + addr + "/v1/sibling/manage/meeting-point")
	if got := reachErr("stag", err).Error(); got != "stag isn't reachable right now" {
		t.Fatalf("refused: %q", got)
	}
	if got := reachErr("stag", context.DeadlineExceeded).Error(); got != "stag isn't reachable right now" {
		t.Fatalf("timeout: %q", got)
	}
	if got := reachErr("stag", errorString("not one of yours")).Error(); !strings.Contains(got, "not one of yours") {
		t.Fatalf("other: %q", got)
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }
