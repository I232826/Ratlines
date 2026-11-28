package agent

import (
	"os"
	"syscall"
)

// DiskSpace is the free and total space of the filesystem holding path
// (or, while path doesn't exist yet, the nearest folder above it).
func DiskSpace(path string) (free, total int64, ok bool) {
	for p := path; p != "" && p != "/"; {
		if _, err := os.Stat(p); err == nil {
			path = p
			break
		}
		p = parentDir(p)
	}
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil {
		return 0, 0, false
	}
	return int64(st.Bavail) * int64(st.Bsize), int64(st.Blocks) * int64(st.Bsize), true
}

func parentDir(p string) string {
	for i := len(p) - 1; i > 0; i-- {
		if p[i] == '/' {
			return p[:i]
		}
	}
	return "/"
}
