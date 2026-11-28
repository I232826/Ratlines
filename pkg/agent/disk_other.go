//go:build !linux

package agent

// DiskSpace isn't known here.
func DiskSpace(string) (free, total int64, ok bool) { return 0, 0, false }

// MemoryMB isn't known here.
func MemoryMB() int { return 0 }
