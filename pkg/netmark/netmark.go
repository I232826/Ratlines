// Package netmark marks the agent's own sockets (coordinator, relay) so
// they bypass an exit: with an exit chosen, unmarked traffic is routed
// into the mesh, and the agent must still reach its coordinator directly.
package netmark

import (
	"net"
	"sync/atomic"
	"syscall"
	"time"
)

var mark atomic.Int32

// Set sets the mark for new sockets (0: none).
func Set(m int) { mark.Store(int32(m)) }

// Dialer is a net.Dialer that marks its sockets.
func Dialer(timeout, keepAlive time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, KeepAlive: keepAlive, Control: control}
}

func control(_, _ string, c syscall.RawConn) error {
	m := mark.Load()
	if m == 0 {
		return nil
	}
	var serr error
	if err := c.Control(func(fd uintptr) { serr = setMark(int(fd), int(m)) }); err != nil {
		return err
	}
	return serr
}
