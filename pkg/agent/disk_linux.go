package agent

import (
	"os"
	"strconv"
	"strings"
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

// MemoryMB is this machine's memory (MemTotal), in MB (0: unknown).
func MemoryMB() int {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.Atoi(f[1])
			return kb / 1024
		}
	}
	return 0
}
