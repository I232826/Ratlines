//go:build linux

package agentapi

import (
	"context"
	"net"
	"syscall"
)

type peerUIDKey struct{}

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
	uid := -1
	raw.Control(func(fd uintptr) {
		if cr, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
			uid = int(cr.Uid)
		}
	})
	return context.WithValue(ctx, peerUIDKey{}, uid)
}

// PeerUID is the user on the other end of the control socket (-1: not
// known).
func PeerUID(ctx context.Context) int {
	if v, ok := ctx.Value(peerUIDKey{}).(int); ok {
		return v
	}
	return -1
}
