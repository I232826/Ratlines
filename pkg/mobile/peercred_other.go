//go:build !linux

package mobile

import "net"

func sameUser(net.Conn) bool { return false }
