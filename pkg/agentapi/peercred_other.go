//go:build !linux

package agentapi

import (
	"context"
	"net"
)

func withPeerUID(ctx context.Context, _ net.Conn) context.Context { return ctx }

// PeerUID is the user on the other end of the control socket (-1: not
// known).
func PeerUID(context.Context) int { return -1 }

// PeerPID is the process on the other end of the control socket (-1: not
// known).
func PeerPID(context.Context) int { return -1 }
