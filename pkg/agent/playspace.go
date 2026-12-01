package agent

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// A player's space on a gaming machine (their /data: Steam, Lutris, their
// games, saves, uploads) is a fixed-size area of its own: an ext4 image
// file, sparse (it takes disk only as it fills), mounted over the player's
// folder. A download past the limit fails inside the launcher; nobody can
// fill the host's disk. Raising the limit grows it in place; lowering it
// shrinks it at the next start, when what's in it fits.

// PlaySpaces keeps the players' images, in StateDir/play-space.
type PlaySpaces struct {
	StateDir string
	mu       sync.Mutex
}

// DefaultSpaceGB is a player's space when the owner set none.
const DefaultSpaceGB = 100

func (p *PlaySpaces) dir() string { return filepath.Join(p.StateDir, "play-space") }

// Limited: this machine can give players spaces of their own (the agent
// runs as root, with e2fsprogs). Otherwise their folder is a plain one.
func (p *PlaySpaces) Limited() bool {
	if os.Geteuid() != 0 {
		return false
	}
	for _, t := range []string{"mkfs.ext4", "resize2fs", "e2fsck", "mount", "umount", "losetup"} {
		if _, err := exec.LookPath(t); err != nil {
			return false
		}
	}
	return true
}

// Sizes is every player's space as it is now (bytes, the images' size).
func (p *PlaySpaces) Sizes() map[string]int64 {
	out := map[string]int64{}
	ents, _ := os.ReadDir(p.dir())
	for _, e := range ents {
		if g, ok := strings.CutSuffix(e.Name(), ".img"); ok {
			if fi, err := e.Info(); err == nil {
				out[g] = fi.Size()
			}
		}
	}
	return out
}

// Ensure makes guest's space ready at folder (their /data, already made
// and owned by the sandbox account): gb for them, at most totalGB for all
// players' spaces together (0: no such cap).
func (p *PlaySpaces) Ensure(guest, folder string, gb, totalGB int) error {
	if !p.Limited() {
		return nil
	}
	if gb <= 0 {
		gb = DefaultSpaceGB
	}
	want := int64(gb) << 30
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := os.MkdirAll(p.dir(), 0o700); err != nil {
		return err
	}
	img := filepath.Join(p.dir(), guest+".img")
	if totalGB > 0 {
		var others int64
		for g, size := range p.Sizes() {
			if g != guest {
				others += size
			}
		}
		if others+want > int64(totalGB)<<30 {
			return errors.New("this machine's space for players is full: its owner can give more, or less to each")
		}
	}
	if mounted(folder) {
		givePlayer(folder)
		// In use (a session runs, or ran since the agent started): it
		// can only grow now.
		if fi, err := os.Stat(img); err == nil && fi.Size() < want {
			if err := os.Truncate(img, want); err != nil {
				return err
			}
			// The loop device takes the file's new size, then ext4 grows
			// on it while mounted.
			out, err := exec.Command("losetup", "-j", img).Output()
			dev, _, _ := strings.Cut(string(out), ":")
			if err != nil || !strings.HasPrefix(dev, "/dev/loop") {
				return fmt.Errorf("the space's loop device: %v", err)
			}
			if err := run("losetup", "-c", dev); err != nil {
				return err
			}
			return run("resize2fs", dev)
		}
		return nil
	}
	var st syscall.Stat_t
	if err := syscall.Stat(folder, &st); err != nil {
		return err
	}
	fresh := false
	if _, err := os.Stat(img); errors.Is(err, os.ErrNotExist) {
		if err := p.create(img, want, st.Uid, st.Gid); err != nil {
			os.Remove(img)
			return err
		}
		fresh = true
	} else if err := p.resize(img, want); err != nil {
		return err
	}
	// A player who had a plain folder here (before spaces): what's in it
	// moves into their space.
	var old string
	if fresh && !emptyDir(folder) {
		old = folder + ".before-space"
		if err := os.Rename(folder, old); err != nil {
			return err
		}
		if err := os.Mkdir(folder, 0o700); err != nil {
			return err
		}
		os.Chown(folder, int(st.Uid), int(st.Gid))
	}
	if err := run("mount", "-o", "loop,nosuid,nodev", img, folder); err != nil {
		return err
	}
	if old != "" {
		if err := run("cp", "-a", old+"/.", folder+"/"); err != nil {
			return fmt.Errorf("moving their files into their space: %w (they're kept in %s)", err, old)
		}
		os.RemoveAll(old)
	}
	if err := os.Chown(folder, int(st.Uid), int(st.Gid)); err != nil {
		return err
	}
	givePlayer(folder)
	return nil
}

// givePlayer hands ext4's lost+found to whoever owns the space: the
// sandbox (rootless Podman) maps every file in it to the player and
// stops at one it can't open.
func givePlayer(folder string) {
	var st syscall.Stat_t
	if syscall.Stat(folder, &st) == nil {
		os.Lchown(filepath.Join(folder, "lost+found"), int(st.Uid), int(st.Gid))
	}
}

func (p *PlaySpaces) create(img string, size int64, uid, gid uint32) error {
	f, err := os.OpenFile(img, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	if err := os.Truncate(img, size); err != nil {
		return err
	}
	return run("mkfs.ext4", "-q", "-F", "-m", "0", "-E", fmt.Sprintf("root_owner=%d:%d,lazy_itable_init=1,discard", uid, gid), img)
}

// resize brings an image that isn't mounted to size: grown always, shrunk
// only when what's in it fits (with a little room).
func (p *PlaySpaces) resize(img string, size int64) error {
	fi, err := os.Stat(img)
	if err != nil || fi.Size() == size {
		return err
	}
	if err := fsck(img); err != nil {
		return err
	}
	if size > fi.Size() {
		if err := os.Truncate(img, size); err != nil {
			return err
		}
		return run("resize2fs", img)
	}
	// Smaller: resize2fs refuses when the files don't fit; then it stays.
	if run("resize2fs", img, fmt.Sprintf("%dK", size>>10)) != nil {
		return nil
	}
	return os.Truncate(img, size)
}

// Usage is guest's space: used and total bytes (ok false: no space of
// their own, or not mounted now).
func (p *PlaySpaces) Usage(folder string) (used, total int64, ok bool) {
	if !mounted(folder) {
		return 0, 0, false
	}
	var st syscall.Statfs_t
	if syscall.Statfs(folder, &st) != nil {
		return 0, 0, false
	}
	total = int64(st.Blocks) * int64(st.Bsize)
	return total - int64(st.Bfree)*int64(st.Bsize), total, true
}

// mounted: something is mounted at dir.
func mounted(dir string) bool {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if fields := strings.Fields(sc.Text()); len(fields) > 4 && unescapeMount(fields[4]) == dir {
			return true
		}
	}
	return false
}

func unescapeMount(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}

func emptyDir(dir string) bool {
	ents, err := os.ReadDir(dir)
	return err == nil && len(ents) == 0
}

// fsck checks (and repairs) a space's file system before it's resized.
// e2fsck's 1 and 2 mean "found something and fixed it" (a journal replayed
// after the machine went down with the space mounted, say): that's fine.
func fsck(img string) error {
	out, err := exec.Command("e2fsck", "-f", "-p", img).CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() <= 2 {
		return nil
	}
	if err != nil {
		return fmt.Errorf("checking the space: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %s", name, strings.TrimSpace(string(out)))
	}
	return nil
}

// SpaceTaken is what the players' spaces in stateDir take on disk now
// (their images are sparse: only what's filled).
func SpaceTaken(stateDir string) int64 {
	var n int64
	ents, _ := os.ReadDir(filepath.Join(stateDir, "play-space"))
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".img") {
			continue
		}
		var st syscall.Stat_t
		if syscall.Stat(filepath.Join(stateDir, "play-space", e.Name()), &st) == nil {
			n += st.Blocks * 512
		}
	}
	return n
}
