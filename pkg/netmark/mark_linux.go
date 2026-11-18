//go:build linux

package netmark

import "golang.org/x/sys/unix"

func setMark(fd, m int) error { return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, m) }
