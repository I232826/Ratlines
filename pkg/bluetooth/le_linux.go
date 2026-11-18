//go:build linux

package bluetooth

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux: Bluetooth Low Energy L2CAP connection-oriented channels, straight
// from the kernel.
//
// Low Energy rather than classic RFCOMM because classic links between
// devices that support Secure Simple Pairing are always authenticated,
// so a stranger's connection makes bluetoothd ask (or refuse) to pair.
// An LE channel at the lowest security level needs no pairing and no
// link encryption; the caller's own channel (Noise, keyed to the
// devices' identities) provides both.
//
// The listening side advertises as connectable through the kernel's
// management interface (works alongside bluetoothd); the dialing side's
// kernel scans for that advertisement and connects.

// PSM is the LE L2CAP channel Ratlines listens on (in the dynamic range,
// fixed so devices can dial each other without discovery).
const PSM = 0x00AB

const (
	hciGetDevInfo = 0x800448d3 // _IOR('H', 211, int)
	hciUp         = 1 << 0     // HCI_UP in hci_dev_info.flags
	hciDevNone    = 0xffff

	mgmtEvCmdComplete   = 0x0001
	mgmtEvCmdStatus     = 0x0002
	mgmtOpReadAdvFeat   = 0x003D
	mgmtOpAddAdv        = 0x003E
	mgmtOpRemoveAdv     = 0x003F
	mgmtAdvConnectable  = 1 << 0
	mgmtAdvManagedFlags = 1 << 3
)

// ratlinesUUID identifies Ratlines advertisements (for future discovery,
// and so they're recognisable in a scanner): a random 128-bit UUID,
// b7a1e5d2-4c3f-4e8a-9b1d-5a7e2c0f9e31, little-endian as AD wants it.
var ratlinesUUID = [16]byte{0x31, 0x9e, 0x0f, 0x2c, 0x7e, 0x5a, 0x1d, 0x9b, 0x8a, 0x4e, 0x3f, 0x4c, 0xd2, 0xe5, 0xa1, 0xb7}

type leRadio struct {
	id   int
	dev  string
	addr [6]byte // most significant byte first, as written

	mu       sync.Mutex
	instance byte  // our advertising instance, 0 if none
	advErr   error // why we couldn't advertise (not root), if so
}

// AdvertiseError says why this radio isn't advertising itself (so other
// devices can't connect unless something else advertises), or nil.
func (r *leRadio) AdvertiseError() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.advErr
}

// openAdapter opens adapter name ("hciN"), or the first that is up.
func openAdapter(name string) (Radio, error) {
	ids, err := adapterIDs()
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		dev := "hci" + strconv.Itoa(id)
		if name != "" && dev != name {
			continue
		}
		addr, up, err := devInfo(id)
		if err != nil {
			if name != "" {
				return nil, err
			}
			continue
		}
		if !up {
			if name != "" {
				return nil, fmt.Errorf("bluetooth: %s is down (power it on: bluetoothctl power on)", dev)
			}
			continue
		}
		return &leRadio{id: id, dev: dev, addr: addr}, nil
	}
	if name != "" {
		return nil, fmt.Errorf("bluetooth: no adapter %s", name)
	}
	return nil, ErrNoAdapter
}

func adapterIDs() ([]int, error) {
	ents, err := os.ReadDir("/sys/class/bluetooth")
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoAdapter
	}
	if err != nil {
		return nil, err
	}
	var ids []int
	for _, e := range ents {
		// hci0, not hci0:256 (connections show up here too)
		if n, ok := strings.CutPrefix(e.Name(), "hci"); ok {
			if id, err := strconv.Atoi(n); err == nil {
				ids = append(ids, id)
			}
		}
	}
	sort.Ints(ids)
	return ids, nil
}

// devInfo asks the kernel for an adapter's address and whether it's up.
func devInfo(id int) ([6]byte, bool, error) {
	var addr [6]byte
	fd, err := unix.Socket(unix.AF_BLUETOOTH, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.BTPROTO_HCI)
	if err != nil {
		return addr, false, fmt.Errorf("bluetooth: %w", err)
	}
	defer unix.Close(fd)
	// struct hci_dev_info: dev_id u16, name [8], bdaddr [6], flags u32 @16, ...
	var info [128]byte
	binary.NativeEndian.PutUint16(info[0:], uint16(id))
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), hciGetDevInfo, uintptr(unsafe.Pointer(&info[0]))); e != 0 {
		return addr, false, fmt.Errorf("bluetooth: hci%d: %w", id, e)
	}
	for i := 0; i < 6; i++ { // bdaddr_t is least significant byte first
		addr[i] = info[15-i]
	}
	flags := binary.NativeEndian.Uint32(info[16:])
	return addr, flags&hciUp != 0, nil
}

func formatAddr(a [6]byte) string {
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", a[0], a[1], a[2], a[3], a[4], a[5])
}

func parseAddr(s string) ([6]byte, error) {
	var a [6]byte
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return a, fmt.Errorf("bluetooth: bad address %q", s)
	}
	for i, p := range parts {
		b, err := strconv.ParseUint(p, 16, 8)
		if err != nil || len(p) != 2 {
			return a, fmt.Errorf("bluetooth: bad address %q", s)
		}
		a[i] = byte(b)
	}
	return a, nil
}

func reversed(a [6]byte) [6]byte {
	return [6]byte{a[5], a[4], a[3], a[2], a[1], a[0]}
}

func (r *leRadio) Addr() string { return formatAddr(r.addr) }

func socket() (int, error) {
	fd, err := unix.Socket(unix.AF_BLUETOOTH, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.BTPROTO_L2CAP)
	if err != nil {
		return -1, fmt.Errorf("bluetooth: l2cap socket: %w", err)
	}
	return fd, nil
}

// x/sys/unix writes SockaddrL2.Addr most significant byte first.
func (r *leRadio) sockaddr(psm uint16) *unix.SockaddrL2 {
	return &unix.SockaddrL2{PSM: psm, Addr: r.addr, AddrType: unix.BDADDR_LE_PUBLIC}
}

func (r *leRadio) Listen() (net.Listener, error) {
	fd, err := socket()
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, r.sockaddr(PSM)); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("bluetooth: listen on %s PSM %#x: %w", r.dev, PSM, err)
	}
	if err := unix.Listen(fd, 8); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if err := r.advertise(); err != nil {
		if !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EACCES) {
			unix.Close(fd)
			return nil, err
		}
		// Not root: listen anyway; something else has to advertise.
		r.mu.Lock()
		r.advErr = err
		r.mu.Unlock()
	}
	return &leListener{f: os.NewFile(uintptr(fd), "l2cap-listener"), r: r}, nil
}

func (r *leRadio) Dial(ctx context.Context, addr string) (net.Conn, error) {
	to, err := parseAddr(addr)
	if err != nil {
		return nil, err
	}
	fd, err := socket()
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, r.sockaddr(0)); err != nil {
		unix.Close(fd)
		return nil, err
	}
	err = unix.Connect(fd, &unix.SockaddrL2{PSM: PSM, Addr: to, AddrType: unix.BDADDR_LE_PUBLIC})
	if err != nil && err != unix.EINPROGRESS {
		unix.Close(fd)
		return nil, fmt.Errorf("bluetooth: connect %s: %w", addr, err)
	}
	f := os.NewFile(uintptr(fd), "l2cap")
	if err == unix.EINPROGRESS {
		if err := waitConnected(ctx, f); err != nil {
			f.Close()
			return nil, fmt.Errorf("bluetooth: connect %s: %w", addr, err)
		}
	}
	return newConn(f, r.Addr(), addr)
}

// waitConnected waits for a non-blocking connect to finish.
func waitConnected(ctx context.Context, f *os.File) error {
	if d, ok := ctx.Deadline(); ok {
		_ = f.SetWriteDeadline(d)
	}
	stop := context.AfterFunc(ctx, func() { _ = f.SetWriteDeadline(time.Unix(1, 0)) })
	defer stop()
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var soErr error
	first := true
	werr := rc.Write(func(fd uintptr) bool {
		if first {
			first = false
			return false // wait until writable
		}
		n, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR)
		if err != nil {
			soErr = err
		} else if n != 0 {
			soErr = unix.Errno(n)
		}
		return true
	})
	_ = f.SetWriteDeadline(time.Time{})
	if werr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return werr
	}
	return soErr
}

type leListener struct {
	f    *os.File
	r    *leRadio
	once sync.Once
}

func (l *leListener) Accept() (net.Conn, error) {
	rc, err := l.f.SyscallConn()
	if err != nil {
		return nil, err
	}
	var nfd int
	var sa unix.Sockaddr
	var aerr error
	err = rc.Read(func(fd uintptr) bool {
		nfd, sa, aerr = unix.Accept4(int(fd), unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC)
		return aerr != unix.EAGAIN
	})
	if err != nil {
		if errors.Is(err, os.ErrClosed) {
			return nil, net.ErrClosed
		}
		return nil, err
	}
	if aerr != nil {
		return nil, aerr
	}
	remote := "?"
	if p, ok := sa.(*unix.SockaddrL2); ok {
		// Unlike when writing one, x/sys/unix hands back bdaddr_t order.
		remote = formatAddr(reversed(p.Addr))
	}
	return newConn(os.NewFile(uintptr(nfd), "l2cap"), l.r.Addr(), remote)
}

func (l *leListener) Close() error {
	l.once.Do(l.r.stopAdvertising)
	return l.f.Close()
}

func (l *leListener) Addr() net.Addr { return btAddr(l.r.Addr()) }

// leConn is a connected L2CAP channel. Its socket is SOCK_SEQPACKET: a
// read returns one whole packet (SDU) and must have room for it, so reads
// go through a buffer of the channel's MTU and come out as a stream.
type leConn struct {
	*os.File
	local, remote string
	buf           []byte
	pending       []byte
	mtu           int
}

const (
	solBluetooth = 274
	btRcvMTU     = 13
	btSndMTU     = 12
)

func newConn(f *os.File, local, remote string) (*leConn, error) {
	c := &leConn{File: f, local: local, remote: remote, mtu: 672}
	if rc, err := f.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) {
			// The kernel writes a u16 into the int.
			if n, err := unix.GetsockoptInt(int(fd), solBluetooth, btRcvMTU); err == nil && n&0xffff > 0 {
				c.buf = make([]byte, n&0xffff)
			}
			if n, err := unix.GetsockoptInt(int(fd), solBluetooth, btSndMTU); err == nil && n&0xffff > 0 {
				c.mtu = n & 0xffff
			}
		})
	}
	if c.buf == nil {
		c.buf = make([]byte, 65535)
	}
	return c, nil
}

func (c *leConn) Read(p []byte) (int, error) {
	if len(c.pending) == 0 {
		n, err := c.File.Read(c.buf)
		if err != nil {
			return 0, err
		}
		c.pending = c.buf[:n]
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// Write sends p as packets of at most the peer's MTU.
func (c *leConn) Write(p []byte) (int, error) {
	sent := 0
	for sent < len(p) {
		end := min(sent+c.mtu, len(p))
		n, err := c.File.Write(p[sent:end])
		sent += n
		if err != nil {
			return sent, err
		}
	}
	return sent, nil
}

func (c *leConn) LocalAddr() net.Addr  { return btAddr(c.local) }
func (c *leConn) RemoteAddr() net.Addr { return btAddr(c.remote) }

// --- advertising, through the kernel's Bluetooth management interface

// advertise makes this adapter connectable over LE (so peers' kernels,
// scanning for it, can connect), with an instance of its own.
func (r *leRadio) advertise() error {
	m, err := openMgmt()
	if err != nil {
		return err
	}
	defer m.close()
	feat, err := m.do(mgmtOpReadAdvFeat, uint16(r.id), nil)
	if err != nil {
		return fmt.Errorf("bluetooth: %s can't advertise: %w", r.dev, err)
	}
	if len(feat) < 8 || feat[6] == 0 {
		return fmt.Errorf("bluetooth: %s supports no advertising instances", r.dev)
	}
	// The last instance: bluetoothd hands out instances from 1 upwards.
	inst := feat[6]
	ad := append([]byte{17, 0x07}, ratlinesUUID[:]...) // complete list of 128-bit UUIDs
	p := []byte{inst}
	p = binary.LittleEndian.AppendUint32(p, mgmtAdvConnectable|mgmtAdvManagedFlags)
	p = binary.LittleEndian.AppendUint16(p, 0) // duration: default
	p = binary.LittleEndian.AppendUint16(p, 0) // timeout: none
	p = append(p, byte(len(ad)), 0)
	p = append(p, ad...)
	if _, err := m.do(mgmtOpAddAdv, uint16(r.id), p); err != nil {
		return fmt.Errorf("bluetooth: advertise on %s: %w", r.dev, err)
	}
	r.mu.Lock()
	r.instance = inst
	r.mu.Unlock()
	return nil
}

func (r *leRadio) stopAdvertising() {
	r.mu.Lock()
	inst := r.instance
	r.instance = 0
	r.mu.Unlock()
	if inst == 0 {
		return
	}
	if m, err := openMgmt(); err == nil {
		_, _ = m.do(mgmtOpRemoveAdv, uint16(r.id), []byte{inst})
		m.close()
	}
}

type mgmt struct{ fd int }

func openMgmt() (*mgmt, error) {
	fd, err := unix.Socket(unix.AF_BLUETOOTH, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.BTPROTO_HCI)
	if err != nil {
		return nil, fmt.Errorf("bluetooth: management socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrHCI{Dev: hciDevNone, Channel: unix.HCI_CHANNEL_CONTROL}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("bluetooth: management socket (needs root or CAP_NET_ADMIN): %w", err)
	}
	tv := unix.NsecToTimeval((3 * time.Second).Nanoseconds())
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	return &mgmt{fd: fd}, nil
}

func (m *mgmt) close() { unix.Close(m.fd) }

var mgmtStatus = map[byte]string{
	0x01: "unknown command", 0x03: "failed", 0x04: "connect failed", 0x0a: "busy", 0x0b: "rejected",
	0x0c: "not supported", 0x0d: "invalid parameters", 0x0f: "not powered", 0x11: "invalid index",
	0x14: "permission denied",
}

// do sends one command and waits for its reply, skipping other events.
func (m *mgmt) do(op, index uint16, params []byte) ([]byte, error) {
	pkt := binary.LittleEndian.AppendUint16(nil, op)
	pkt = binary.LittleEndian.AppendUint16(pkt, index)
	pkt = binary.LittleEndian.AppendUint16(pkt, uint16(len(params)))
	pkt = append(pkt, params...)
	if _, err := unix.Write(m.fd, pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 1024)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		n, err := unix.Read(m.fd, buf)
		if err != nil {
			return nil, err
		}
		if n < 9 {
			continue
		}
		ev, idx, plen := binary.LittleEndian.Uint16(buf), binary.LittleEndian.Uint16(buf[2:]), int(binary.LittleEndian.Uint16(buf[4:]))
		if idx != index || (ev != mgmtEvCmdComplete && ev != mgmtEvCmdStatus) || n < 6+plen || binary.LittleEndian.Uint16(buf[6:]) != op {
			continue
		}
		if status := buf[8]; status == 0x14 {
			return nil, fmt.Errorf("permission denied (needs root or CAP_NET_ADMIN): %w", unix.EPERM)
		} else if status != 0 {
			msg := mgmtStatus[status]
			if msg == "" {
				msg = fmt.Sprintf("status %#x", status)
			}
			return nil, errors.New(msg)
		}
		return append([]byte(nil), buf[9:6+plen]...), nil
	}
	return nil, errors.New("no reply")
}
