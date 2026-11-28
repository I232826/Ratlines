//go:build linux

package agentapi

import (
	"context"
	"net"
	"syscall"
)

type peerUIDKey struct{}
type peerPIDKey struct{}

// withPeerUID notes which user is on the other end of a control socket
// connection (SO_PEERCRED).
func withPeerUID(ctx context.Context, c net.Conn) context.Context {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return ctx
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return ctx
	}
	uid, pid := -1, -1
	raw.Control(func(fd uintptr) {
		if cr, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
			uid, pid = int(cr.Uid), int(cr.Pid)
		}
	})
	return context.WithValue(context.WithValue(ctx, peerUIDKey{}, uid), peerPIDKey{}, pid)
}

// PeerPID is the process on the other end of the control socket (-1: not
// known): polkit asks its user.
func PeerPID(ctx context.Context) int {
	if v, ok := ctx.Value(peerPIDKey{}).(int); ok {
		return v
	}
	return -1
}

// PeerUID is the user on the other end of the control socket (-1: not
// known).
func PeerUID(ctx context.Context) int {
	if v, ok := ctx.Value(peerUIDKey{}).(int); ok {
		return v
	}
	return -1
}
