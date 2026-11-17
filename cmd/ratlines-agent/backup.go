package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"ratlines/pkg/backup"
)

// -backup and -recover: see pkg/backup.

// runBackup writes this device's identity to out: encrypted with a
// passphrase, or with sharesSpec ("K/N") as N share files any K of which
// recover it.
func runBackup(stateDir, out, sharesSpec string) error {
	b, err := backup.Collect(stateDir)
	if err != nil {
		return err
	}
	what := b.Device
	if what == "" {
		what = stateDir
	}
	if sharesSpec != "" {
		k, n, err := parseShares(sharesSpec)
		if err != nil {
			return err
		}
		shares, err := backup.Split(b, k, n)
		if err != nil {
			return err
		}
		var names []string
		for i, s := range shares {
			name := fmt.Sprintf("%s.%d-of-%d", out, i+1, n)
			if err := writeNew(name, s); err != nil {
				return err
			}
			names = append(names, name)
		}
		fmt.Printf("Backed up %s (%s) as %d shares; any %d recover it:\n  %s\n",
			what, strings.Join(b.Names(), ", "), n, k, strings.Join(names, "\n  "))
		fmt.Printf("Give each share to a different device or person. Fewer than %d reveal nothing; %d together are this device's keys.\n", k, k)
		return nil
	}
	pass, err := passphrase(true)
	if err != nil {
		return err
	}
	defer clear(pass)
	sealed, err := backup.Seal(b, pass)
	if err != nil {
		return err
	}
	if err := writeNew(out, sealed); err != nil {
		return err
	}
	fmt.Printf("Backed up %s (%s) to %s, encrypted with your passphrase.\n", what, strings.Join(b.Names(), ", "), out)
	fmt.Println("Keep it somewhere other than this device. Without the passphrase it can't be recovered.")
	return nil
}

// runRecover restores an identity from a passphrase backup or shares.
func runRecover(stateDir string, files []string, overwrite bool) error {
	if len(files) == 0 {
		return errors.New("usage: ratlines-agent -recover BACKUP  or  -recover SHARE SHARE...")
	}
	var raw [][]byte
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		raw = append(raw, b)
	}
	b, err := backup.Open(raw, func() ([]byte, error) { return passphrase(false) })
	if err != nil {
		return err
	}
	if err := b.Restore(stateDir, overwrite); err != nil {
		if errors.Is(err, backup.ErrExists) {
			return fmt.Errorf("%w; stop its agent and pass -overwrite to replace it", err)
		}
		return err
	}
	what := b.Device
	if what == "" {
		what = "the identity"
	}
	fmt.Printf("Recovered %s (backed up %s) into %s: %s\n", what, b.Created.Format("2006-01-02 15:04 MST"), stateDir, strings.Join(b.Names(), ", "))
	fmt.Println("If this device was revoked or panicked since, the recovered identity is still revoked: enroll it again instead.")
	return nil
}

func parseShares(spec string) (k, n int, err error) {
	a, b, ok := strings.Cut(spec, "/")
	if ok {
		k, err = strconv.Atoi(a)
		if err == nil {
			n, err = strconv.Atoi(b)
		}
	}
	if !ok || err != nil || k < 2 || n < k || n > 255 {
		return 0, 0, fmt.Errorf("-backup-shares wants K/N with 2 <= K <= N, like 2/3; got %q", spec)
	}
	return k, n, nil
}

// writeNew writes a 0600 file, refusing to replace an existing one (an
// older backup may be the only good copy).
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; not overwriting a backup", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// passphrase comes from RATLINES_BACKUP_PASSPHRASE, else is asked for on
// the terminal (twice when making a backup).
func passphrase(confirm bool) ([]byte, error) {
	if p := os.Getenv("RATLINES_BACKUP_PASSPHRASE"); p != "" {
		return []byte(p), nil
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("no terminal to ask for the passphrase on; set RATLINES_BACKUP_PASSPHRASE")
	}
	defer tty.Close()
	p, err := ask(tty, "Backup passphrase: ")
	if err != nil {
		return nil, err
	}
	if confirm {
		if len([]rune(string(p))) < backup.MinPassphrase {
			return nil, fmt.Errorf("the passphrase needs at least %d characters", backup.MinPassphrase)
		}
		again, err := ask(tty, "Again: ")
		if err != nil {
			return nil, err
		}
		defer clear(again)
		if !bytes.Equal(p, again) {
			return nil, errors.New("the passphrases don't match")
		}
	}
	return p, nil
}

// ask reads a line from tty with echo off.
func ask(tty *os.File, prompt string) ([]byte, error) {
	fd := int(tty.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	noEcho := *old
	noEcho.Lflag &^= unix.ECHO
	noEcho.Lflag |= unix.ICANON | unix.ISIG
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &noEcho); err != nil {
		return nil, err
	}
	defer unix.IoctlSetTermios(fd, unix.TCSETS, old)
	fmt.Fprint(tty, prompt)
	line, err := bufio.NewReader(tty).ReadBytes('\n')
	fmt.Fprintln(tty)
	if err != nil {
		return nil, err
	}
	return bytes.TrimRight(line, "\r\n"), nil
}
