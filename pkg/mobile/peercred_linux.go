//go:build linux

package mobile

import (
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// sameUser reports whether a unix socket's peer runs as this process's
// user — on Android, this app (every app has its own uid).
func sameUser(c net.Conn) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Ucred
	var cerr error
	_ = raw.Control(func(fd uintptr) { cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	return cerr == nil && cred != nil && int(cred.Uid) == os.Getuid()
}
