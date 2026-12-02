package agent

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// keyOpen is a program that opened one of the agent's key files.
type keyOpen struct {
	what string
	uid  string // whose login it came from ("": not known)
}

// keyWatch watches the key files (fanotify, as root). It's asked before one
// is opened, while whoever opens it is still there to be told; it always
// lets them.
type keyWatch struct {
	fd     int
	marked map[string]uint64 // path → inode
	off    bool

	mu  sync.Mutex
	out []keyOpen
}

// keyOpens are the programs that opened a key file since last asked, but
// Ratlines itself.
func (c *CoOwn) keyOpens() []keyOpen {
	w := &c.keys
	if w.off {
		return nil
	}
	if w.marked == nil {
		fd, err := unix.FanotifyInit(unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC, unix.O_RDONLY|unix.O_CLOEXEC)
		if err != nil {
			w.off = true
			c.Logger.Warn("seal: who opens the keys isn't watched here", "err", err)
			return nil
		}
		w.fd, w.marked = fd, map[string]uint64{}
		go w.run()
	}
	for _, dir := range []string{c.Dir, c.Base} {
		for _, k := range sealKeys {
			p := filepath.Join(dir, k)
			var st unix.Stat_t
			if unix.Stat(p, &st) != nil || w.marked[p] == st.Ino {
				continue
			}
			// Written anew, it's another file.
			if err := unix.FanotifyMark(w.fd, unix.FAN_MARK_ADD, unix.FAN_OPEN_PERM, unix.AT_FDCWD, p); err != nil {
				c.Logger.Warn("seal", "watch", p, "err", err)
				continue
			}
			w.marked[p] = st.Ino
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.out
	w.out = nil
	return out
}

// run answers the kernel. If it ends, the watch does (opening isn't held
// up by it).
func (w *keyWatch) run() {
	defer unix.Close(w.fd)
	buf := make([]byte, 64<<10)
	size := int(unsafe.Sizeof(unix.FanotifyEventMetadata{}))
	for {
		n, err := unix.Read(w.fd, buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return
		}
		for b := buf[:n]; len(b) >= size; {
			l := int(binary.NativeEndian.Uint32(b[0:4]))
			if l < size || l > len(b) {
				break
			}
			fd, pid := int32(binary.NativeEndian.Uint32(b[16:20])), int32(binary.NativeEndian.Uint32(b[20:24]))
			b = b[l:]
			if fd < 0 {
				continue
			}
			k, ok := whoOpens(fd, pid)
			var r [8]byte // struct fanotify_response
			binary.NativeEndian.PutUint32(r[0:4], uint32(fd))
			binary.NativeEndian.PutUint32(r[4:8], unix.FAN_ALLOW)
			unix.Write(w.fd, r[:])
			unix.Close(int(fd))
			if ok {
				w.mu.Lock()
				if len(w.out) < 100 {
					w.out = append(w.out, k)
				}
				w.mu.Unlock()
			}
		}
	}
}

// whoOpens is who opens the file at fd (false: Ratlines).
func whoOpens(fd, pid int32) (keyOpen, bool) {
	if int(pid) == os.Getpid() {
		return keyOpen{}, false
	}
	exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if strings.TrimSuffix(exe, " (deleted)") == agentFile() {
		return keyOpen{}, false
	}
	if exe == "" {
		exe = "a program"
	}
	name, _ := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	k := keyOpen{what: fmt.Sprintf("%s opened Ratlines' %s", filepath.Base(exe), filepath.Base(name))}
	if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/loginuid", pid)); err == nil {
		if u, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 32); err == nil && u != 1<<32-1 {
			k.uid = strconv.FormatUint(u, 10)
		}
	}
	return k, true
}

func accountName(uid string) string {
	u, err := user.LookupId(uid)
	if err != nil {
		return ""
	}
	return u.Username
}
