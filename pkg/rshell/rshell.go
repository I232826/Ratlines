// Package rshell is a remote terminal over one connection: what
// `rali ssh` uses to reach a shell in a container on another machine.
// Frames carry the terminal's bytes, window sizes and the exit status:
//
//	[type 1 byte][length 2 bytes, big-endian][payload]
//	type 0: data · 1: window size (cols, rows: 2 bytes each) · 2: exit (status: 1 byte)
//
// The host side runs the shell on a pseudo-terminal of its own (Linux).
package rshell

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	FrameData   = 0
	FrameResize = 1
	FrameExit   = 2
)

// Writer frames writes; safe for concurrent use.
type Writer struct {
	mu sync.Mutex
	w  io.Writer
}

func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

func (f *Writer) frame(t byte, p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for len(p) > 0 || t != FrameData {
		n := min(len(p), 65535)
		h := []byte{t, byte(n >> 8), byte(n)}
		if _, err := f.w.Write(append(h, p[:n]...)); err != nil {
			return err
		}
		p = p[n:]
		if t != FrameData {
			break
		}
	}
	return nil
}

// Write sends terminal bytes.
func (f *Writer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return len(p), f.frame(FrameData, p)
}

// Resize sends a window size.
func (f *Writer) Resize(cols, rows uint16) error {
	b := make([]byte, 4)
	binary.BigEndian.PutUint16(b, cols)
	binary.BigEndian.PutUint16(b[2:], rows)
	return f.frame(FrameResize, b)
}

// Exit sends the shell's exit status.
func (f *Writer) Exit(code int) error { return f.frame(FrameExit, []byte{byte(code)}) }

// Read reads one frame.
func Read(r io.Reader) (t byte, payload []byte, err error) {
	h := make([]byte, 3)
	if _, err := io.ReadFull(r, h); err != nil {
		return 0, nil, err
	}
	n := int(h[1])<<8 | int(h[2])
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, err
	}
	return h[0], p, nil
}

// --- the host: a pseudo-terminal

// openPTY opens a pseudo-terminal pair.
func openPTY() (master, slave *os.File, err error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		m.Close()
		return nil, nil, err
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	s, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	return m, s, nil
}

func setSize(f *os.File, cols, rows uint16) {
	ws := unix.Winsize{Col: cols, Row: rows}
	unix.IoctlSetWinsize(int(f.Fd()), unix.TIOCSWINSZ, &ws)
}

// Serve runs cmd on a pseudo-terminal and connects it to conn until the
// shell ends or the connection does.
func Serve(conn io.ReadWriter, cmd *exec.Cmd) error {
	m, s, err := openPTY()
	if err != nil {
		return err
	}
	defer m.Close()
	setSize(m, 80, 24)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, s
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		s.Close()
		return err
	}
	s.Close()
	out := NewWriter(conn)
	go func() { // the user's keys and window sizes
		for {
			t, p, err := Read(conn)
			if err != nil {
				cmd.Process.Signal(syscall.SIGHUP)
				return
			}
			switch t {
			case FrameData:
				m.Write(p)
			case FrameResize:
				if len(p) == 4 {
					setSize(m, binary.BigEndian.Uint16(p), binary.BigEndian.Uint16(p[2:]))
				}
			}
		}
	}()
	io.Copy(out, m) // ends when the shell does (EIO on the master)
	code := 0
	if err := cmd.Wait(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			code = 255
		}
	}
	return out.Exit(code)
}

// --- the user's side: the local terminal

// Raw puts the terminal on fd into raw mode; restore undoes it.
func Raw(fd int) (restore func(), err error) {
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	raw := *old
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &raw); err != nil {
		return nil, err
	}
	return func() { unix.IoctlSetTermios(fd, unix.TCSETS, old) }, nil
}

// Size is the terminal's window size on fd.
func Size(fd int) (cols, rows uint16) {
	ws, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
	if err != nil {
		return 80, 24
	}
	return ws.Col, ws.Row
}
