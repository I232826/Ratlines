//go:build linux

// Package vpad makes a virtual Xbox 360-style controller (uinput) for a
// play session (COMPUTE.md). The agent creates it as root on the host and
// hands its event device to the session's container only, owned by the
// container's game user; the session runner then drives it by writing
// input events to that device. Games and Steam see an ordinary pad.
package vpad

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Event codes, as the kernel's xpad driver uses them.
const (
	evSyn = 0x00
	evKey = 0x01
	evAbs = 0x03

	BtnSouth  = 0x130 // A
	BtnEast   = 0x131 // B
	BtnNorth  = 0x133 // X
	BtnWest   = 0x134 // Y
	BtnTL     = 0x136
	BtnTR     = 0x137
	BtnSelect = 0x13a
	BtnStart  = 0x13b
	BtnMode   = 0x13c
	BtnThumbL = 0x13d
	BtnThumbR = 0x13e

	AbsX     = 0x00
	AbsY     = 0x01
	AbsZ     = 0x02 // left trigger
	AbsRX    = 0x03
	AbsRY    = 0x04
	AbsRZ    = 0x05 // right trigger
	AbsHat0X = 0x10
	AbsHat0Y = 0x11
)

// Buttons in the order of the session protocol's bit mask (bit 0 = A …).
var Buttons = []uint16{BtnSouth, BtnEast, BtnNorth, BtnWest, BtnTL, BtnTR, BtnSelect, BtnStart, BtnMode, BtnThumbL, BtnThumbR}

func ioc(dir, nr, size uintptr) uintptr { return dir<<30 | size<<16 | 'U'<<8 | nr }

var (
	uiDevCreate = ioc(0, 1, 0)
	uiDevSetup  = ioc(1, 3, 92) // struct uinput_setup
	uiAbsSetup  = ioc(1, 4, 28) // struct uinput_abs_setup
	uiSetEvBit  = ioc(1, 100, 4)
	uiSetKeyBit = ioc(1, 101, 4)
	uiSetAbsBit = ioc(1, 103, 4)
)

func uiGetSysname(n uintptr) uintptr { return ioc(2, 44, n) }

// Pad is one virtual controller; Close unplugs it.
type Pad struct {
	f *os.File
	// Event is its event device, e.g. /dev/input/event27.
	Event string
}

func ioctl(fd uintptr, req, arg uintptr) error {
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, fd, req, arg); e != 0 {
		return e
	}
	return nil
}

// New plugs in a controller named name.
func New(name string) (*Pad, error) {
	f, err := os.OpenFile("/dev/uinput", os.O_WRONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("vpad: %w", err)
	}
	fd := f.Fd()
	fail := func(err error) (*Pad, error) { f.Close(); return nil, fmt.Errorf("vpad: %w", err) }
	for _, ev := range []uintptr{evSyn, evKey, evAbs} {
		if err := ioctl(fd, uiSetEvBit, ev); err != nil {
			return fail(err)
		}
	}
	for _, b := range Buttons {
		if err := ioctl(fd, uiSetKeyBit, uintptr(b)); err != nil {
			return fail(err)
		}
	}
	type absinfo struct{ Value, Min, Max, Fuzz, Flat, Res int32 }
	axes := map[uint16]absinfo{
		AbsX: {Min: -32768, Max: 32767, Fuzz: 16, Flat: 128}, AbsY: {Min: -32768, Max: 32767, Fuzz: 16, Flat: 128},
		AbsRX: {Min: -32768, Max: 32767, Fuzz: 16, Flat: 128}, AbsRY: {Min: -32768, Max: 32767, Fuzz: 16, Flat: 128},
		AbsZ: {Max: 255}, AbsRZ: {Max: 255},
		AbsHat0X: {Min: -1, Max: 1}, AbsHat0Y: {Min: -1, Max: 1},
	}
	for code, ai := range axes {
		if err := ioctl(fd, uiSetAbsBit, uintptr(code)); err != nil {
			return fail(err)
		}
		var b bytes.Buffer
		binary.Write(&b, binary.LittleEndian, struct {
			Code uint16
			_    uint16
			Info absinfo
		}{Code: code, Info: ai})
		buf := b.Bytes()
		if err := ioctl(fd, uiAbsSetup, uintptr(unsafe.Pointer(&buf[0]))); err != nil {
			return fail(err)
		}
	}
	// struct uinput_setup: input_id (bus, vendor, product, version), name[80], ff_effects_max.
	setup := make([]byte, 92)
	binary.LittleEndian.PutUint16(setup[0:], 0x03)   // USB
	binary.LittleEndian.PutUint16(setup[2:], 0x045e) // Microsoft
	binary.LittleEndian.PutUint16(setup[4:], 0x028e) // Xbox 360 controller
	binary.LittleEndian.PutUint16(setup[6:], 0x0110)
	copy(setup[8:87], name)
	if err := ioctl(fd, uiDevSetup, uintptr(unsafe.Pointer(&setup[0]))); err != nil {
		return fail(err)
	}
	if err := ioctl(fd, uiDevCreate, 0); err != nil {
		return fail(err)
	}
	sys := make([]byte, 64)
	if err := ioctl(fd, uiGetSysname(64), uintptr(unsafe.Pointer(&sys[0]))); err != nil {
		return fail(err)
	}
	dir := filepath.Join("/sys/devices/virtual/input", strings.TrimRight(string(sys), "\x00"))
	p := &Pad{f: f}
	// The event node appears a moment after creation.
	for i := 0; i < 50 && p.Event == ""; i++ {
		if ms, _ := filepath.Glob(filepath.Join(dir, "event*")); len(ms) > 0 {
			p.Event = "/dev/input/" + filepath.Base(ms[0])
			if _, err := os.Stat(p.Event); err != nil {
				p.Event = ""
			}
		}
		if p.Event == "" {
			unix.Nanosleep(&unix.Timespec{Nsec: 20e6}, nil)
		}
	}
	if p.Event == "" {
		return fail(fmt.Errorf("no event device under %s", dir))
	}
	return p, nil
}

// GiveTo makes the event device belong to a host uid (the container's game
// user), and nobody else.
func (p *Pad) GiveTo(uid, gid int) error {
	if err := os.Chown(p.Event, uid, gid); err != nil {
		return err
	}
	if err := os.Chmod(p.Event, 0o600); err != nil {
		return err
	}
	// With SELinux, containers may only use devices labelled for them:
	// label this one (not all input devices, as the container_use_devices
	// boolean would).
	if _, err := os.Stat("/sys/fs/selinux/enforce"); err == nil {
		if err := unix.Setxattr(p.Event, "security.selinux", []byte("system_u:object_r:container_file_t:s0\x00"), 0); err != nil {
			return fmt.Errorf("vpad: SELinux label: %w", err)
		}
	}
	return nil
}

// Close unplugs the controller.
func (p *Pad) Close() error { return p.f.Close() }
