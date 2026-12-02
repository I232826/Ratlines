package tpmseal

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// emulator starts a TPM emulator (never the machine's own TPM).
func emulator(t *testing.T) (transport.TPMCloser, func()) {
	t.Helper()
	if _, err := exec.LookPath("swtpm"); err != nil {
		t.Skip("no swtpm here")
	}
	// Socket paths are short.
	dir, err := os.MkdirTemp("", "rltpm")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "s")
	c := exec.Command("swtpm", "socket", "--tpm2", "--tpmstate", "dir="+dir, "--server", "type=unixio,path="+sock, "--flags", "not-need-init,startup-clear")
	if err := c.Start(); err != nil {
		t.Skip("swtpm:", err)
	}
	t.Setenv("RATLINES_TPM_SOCKET", sock)
	var tpm transport.TPMCloser
	for i := 0; i < 50; i++ {
		if tpm, err = Open(); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	stop := func() { tpm.Close(); c.Process.Kill(); c.Wait(); os.RemoveAll(dir) }
	return tpm, stop
}

func TestSeal(t *testing.T) {
	tpm, stop := emulator(t)
	defer stop()
	b, err := Measure(tpm)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Measure(tpm)
	if err != nil || string(again.Key) != string(b.Key) || string(again.Fuse) != string(b.Fuse) || string(again.Name) != string(b.Name) {
		t.Fatal("measuring changed something", err)
	}
	if d, err := Check(tpm, b); d != "" || err != nil {
		t.Fatal(d, err)
	}
	nonce := []byte("0123456789abcdef0123456789abcdef")
	p, err := Prove(tpm, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := Verify(p, nonce, b); d != "" || err != nil {
		t.Fatal(d, err)
	}
	if _, err := Verify(p, []byte("another"), b); err == nil {
		t.Fatal("an old proof counts")
	}
	bad := p
	bad.Quote = append([]byte{}, p.Quote...)
	bad.Quote[len(bad.Quote)-1] ^= 1
	if _, err := Verify(bad, nonce, b); err == nil {
		t.Fatal("a changed proof counts")
	}
	swapped := Proof{p.Fuse, p.FuseSig, p.Quote, p.QuoteSig}
	if _, err := Verify(swapped, nonce, b); err == nil {
		t.Fatal("statements in each other's place count")
	}

	// Another boot.
	pcr, err := tpm2.PCRExtend{PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(4), Auth: tpm2.PasswordAuth(nil)},
		Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: make([]byte, 32)}}}}.Execute(tpm)
	if err != nil {
		t.Fatal(pcr, err)
	}
	p, _ = Prove(tpm, nonce)
	if d, err := Verify(p, nonce, b); d == "" || err != nil {
		t.Fatal("another boot goes unnoticed", err)
	}
	if d, _ := Check(tpm, b); d == "" {
		t.Fatal("another boot goes unnoticed on the machine")
	}

	// The fuse: one way, even if it's deleted and made anew.
	b, _ = Measure(tpm)
	if err := Blow(tpm, b); err != nil {
		t.Fatal(err)
	}
	blown, _ := now(tpm)
	if err := Blow(tpm, b); err != nil {
		t.Fatal(err)
	}
	if n, _ := now(tpm); Count(n.Fuse) != Count(blown.Fuse) {
		t.Fatal("blown twice")
	}
	p, _ = Prove(tpm, nonce)
	if d, err := Verify(p, nonce, b); d != "the fuse is blown" || err != nil {
		t.Fatal(d, err)
	}
	if d, _ := Check(tpm, b); d != "the fuse is blown" {
		t.Fatal(d)
	}
	n, _ := counter(tpm)
	if _, err := (tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHOwner, NVIndex: named(n)}).Execute(tpm); err != nil {
		t.Fatal(err)
	}
	if d, _ := Check(tpm, b); d == "" {
		t.Fatal("a deleted fuse goes unnoticed")
	}
	if _, err := Prove(tpm, nonce); err == nil {
		t.Fatal("proof without a fuse")
	}
	renewed, err := Measure(tpm)
	if err != nil || Count(renewed.Fuse) <= Count(b.Fuse) {
		t.Fatal("a new fuse starts below the old one:", Count(renewed.Fuse), Count(b.Fuse), err)
	}
	p, _ = Prove(tpm, nonce)
	if d, _ := Verify(p, nonce, b); d == "" {
		t.Fatal("a renewed fuse counts")
	}

	// Cleared: the key is another one.
	b, _ = Measure(tpm)
	if _, err := (tpm2.Clear{AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHLockout, Auth: tpm2.PasswordAuth(nil)}}).Execute(tpm); err != nil {
		t.Fatal(err)
	}
	if d, _ := Check(tpm, b); d == "" {
		t.Fatal("a cleared TPM goes unnoticed")
	}
	if _, err := Measure(tpm); err != nil {
		t.Fatal(err)
	}
	p, err = Prove(tpm, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(p, nonce, b); err == nil {
		t.Fatal("a cleared TPM proves something")
	}
}
