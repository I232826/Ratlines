//go:build linux

package presence

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Input event types that mean a person: keys and buttons, relative
// (mouse) and absolute (touchpad, stick) motion.
const (
	evKey = 1
	evRel = 2
	evAbs = 3
)

// inputPropAccelerometer marks motion sensors (a laptop's accelerometer
// reports all the time without anyone there).
const inputPropAccelerometer = 6

// Root is where input devices are (tests replace it).
var (
	DevRoot   = "/dev/input"
	SysfsRoot = "/sys/class/input"
)

// Watch starts watching /dev/input until ctx ends. It needs root (or the
// input group); without access it reports nothing.
func Watch(ctx context.Context) *Watcher {
	w := &Watcher{}
	go w.run(ctx)
	return w
}

func (w *Watcher) run(ctx context.Context) {
	var mu sync.Mutex
	open := map[string]bool{}
	scan := func() {
		ms, _ := filepath.Glob(filepath.Join(DevRoot, "event*"))
		for _, dev := range ms {
			name := filepath.Base(dev)
			mu.Lock()
			seen := open[name]
			mu.Unlock()
			if seen || !Physical(name) {
				continue
			}
			f, err := os.Open(dev)
			if err != nil {
				continue
			}
			mu.Lock()
			open[name] = true
			mu.Unlock()
			go func() {
				defer func() {
					f.Close()
					mu.Lock()
					delete(open, name)
					mu.Unlock()
				}()
				w.read(ctx, f)
			}()
			go func() {
				<-ctx.Done()
				f.Close()
			}()
		}
	}
	scan()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			scan() // hot-plugged devices
		}
	}
}

// read consumes input_event records (struct timeval, u16 type, u16 code,
// s32 value: 24 bytes on 64-bit, 16 on 32-bit).
func (w *Watcher) read(ctx context.Context, f *os.File) {
	size := 24
	if strconv.IntSize == 32 {
		size = 16
	}
	buf := make([]byte, size*64)
	for ctx.Err() == nil {
		n, err := f.Read(buf)
		if err != nil {
			return
		}
		for off := 0; off+size <= n; off += size {
			typ := binary.LittleEndian.Uint16(buf[off+size-8:])
			if typ == evKey || typ == evRel || typ == evAbs {
				w.Touch(time.Now())
				break
			}
		}
	}
}

// Physical reports whether input device eventN is real hardware: not a
// virtual (uinput) device, not a motion sensor.
func Physical(event string) bool {
	dev, err := filepath.EvalSymlinks(filepath.Join(SysfsRoot, event, "device"))
	if err != nil || strings.Contains(dev, "/devices/virtual/") {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(SysfsRoot, event, "device", "properties"))
	if err == nil {
		if v, err := strconv.ParseUint(strings.TrimSpace(lastWord(string(raw))), 16, 64); err == nil && v&(1<<inputPropAccelerometer) != 0 {
			return false
		}
	}
	return true
}

func lastWord(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	return f[len(f)-1]
}
