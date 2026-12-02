package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func signer(t *testing.T) ssh.Signer {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// sign is ssh-keygen -Y sign.
func sign(t *testing.T, s ssh.Signer, ns string, msg []byte) []byte {
	h := sha512.Sum512(msg)
	sig, err := s.Sign(rand.Reader, append([]byte("SSHSIG"), ssh.Marshal(struct {
		A, B, C string
		D       []byte
	}{ns, "", "sha512", h[:]})...))
	if err != nil {
		t.Fatal(err)
	}
	raw := append([]byte("SSHSIG"), ssh.Marshal(struct {
		V       uint32
		K       []byte
		N, R, H string
		S       []byte
	}{1, s.PublicKey().Marshal(), ns, "", "sha512", ssh.Marshal(sig)})...)
	return []byte("-----BEGIN SSH SIGNATURE-----\n" + base64.StdEncoding.EncodeToString(raw) + "\n-----END SSH SIGNATURE-----\n")
}

// What ssh-keygen itself signs is accepted; another key, text or purpose
// isn't.
func TestSSHKeygenSignature(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	dir := t.TempDir()
	key, file := filepath.Join(dir, "k"), filepath.Join(dir, "SHA256SUMS")
	os.WriteFile(file, []byte("sums\n"), 0o600)
	for _, args := range [][]string{{"-q", "-t", "ed25519", "-N", "", "-f", key}, {"-q", "-Y", "sign", "-f", key, "-n", Namespace, file}} {
		if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	pub, _ := os.ReadFile(key + ".pub")
	k, _, _, _, err := ssh.ParseAuthorizedKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := os.ReadFile(file + ".sig")
	if err := VerifySSH(k, Namespace, []byte("sums\n"), sig); err != nil {
		t.Fatalf("ssh-keygen's signature: %v", err)
	}
	if VerifySSH(k, Namespace, []byte("other\n"), sig) == nil || VerifySSH(k, "git", []byte("sums\n"), sig) == nil ||
		VerifySSH(signer(t).PublicKey(), Namespace, []byte("sums\n"), sig) == nil || VerifySSH(k, Namespace, []byte("sums\n"), nil) == nil {
		t.Fatal("a wrong signature passed")
	}
}

type fakeRelease struct {
	tag   string
	sums  []byte
	sig   []byte
	files map[string][]byte
	draft bool
}

// archive is a release's archive with an agent saying what.
func archive(what string) []byte {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, n := range []string{"./desktop/ratlines-app", "./ratlines-agent"} {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o755, Size: int64(len(what)), Typeflag: tar.TypeReg})
		tw.Write([]byte(what))
	}
	tw.Close()
	gz.Close()
	return b.Bytes()
}

func release(t *testing.T, by ssh.Signer, v string) *fakeRelease {
	a := archive("agent " + v)
	f := fmt.Sprintf("ratlines-%s-linux-amd64.tar.gz", v)
	r := &fakeRelease{tag: "v" + v, files: map[string][]byte{f: a}, sums: fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(a), f)}
	if by != nil {
		r.sig = sign(t, by, Namespace, r.sums)
	}
	return r
}

func github(t *testing.T, rs ...*fakeRelease) Source {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	var list []map[string]any
	for _, r := range rs {
		files := map[string][]byte{"SHA256SUMS": r.sums}
		if r.sig != nil {
			files["SHA256SUMS.sig"] = r.sig
		}
		for n, b := range r.files {
			files[n] = b
		}
		var assets []map[string]string
		for n, b := range files {
			p := "/dl/" + r.tag + "/" + n
			mux.HandleFunc(p, func(w http.ResponseWriter, _ *http.Request) { w.Write(b) })
			assets = append(assets, map[string]string{"name": n, "browser_download_url": srv.URL + p})
		}
		list = append(list, map[string]any{"tag_name": r.tag, "draft": r.draft, "published_at": time.Now(), "assets": assets})
	}
	mux.HandleFunc("/repos/"+Repo+"/releases", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(list) })
	return Source{API: srv.URL, Arch: "amd64"}
}

func TestLatestAndFetch(t *testing.T) {
	ctx := context.Background()
	me := signer(t)
	// In any order; drafts, unsigned ones and odd tags don't count.
	draft := release(t, me, "0.9.0")
	draft.draft = true
	s := github(t, release(t, me, "0.1.9"), release(t, me, "0.1.10"), release(t, me, "0.1.4"), draft, release(t, nil, "0.2.0"), release(t, me, "nightly"))
	s.Key = me.PublicKey()
	r, err := s.Latest(ctx)
	if err != nil || r.Version != "0.1.10" {
		t.Fatalf("latest: %+v %v", r, err)
	}
	dir := t.TempDir()
	if err := s.Fetch(ctx, r, filepath.Join(dir, "a")); err != nil {
		t.Fatal(err)
	}
	if err := Agent(filepath.Join(dir, "a"), filepath.Join(dir, "agent")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "agent")); string(b) != "agent 0.1.10" {
		t.Fatalf("agent: %q", b)
	}
	if s.Arch = "riscv64"; true {
		if _, err := s.Latest(ctx); !errors.Is(err, ErrNone) {
			t.Fatalf("not built for this machine: %v", err)
		}
	}
}

// Whoever has the GitHub account, but not the key, gets nothing installed.
func TestNotTheAuthor(t *testing.T) {
	ctx := context.Background()
	me, thief := signer(t), signer(t)
	try := func(what string, rs ...*fakeRelease) {
		t.Helper()
		s := github(t, rs...)
		s.Key = me.PublicKey()
		r, err := s.Latest(ctx)
		dest := filepath.Join(t.TempDir(), "a")
		if err == nil {
			err = s.Fetch(ctx, r, dest)
		}
		if err == nil {
			t.Errorf("%s: installed", what)
		}
		if m, _ := filepath.Glob(dest + "*"); len(m) > 0 {
			t.Errorf("%s: left %v", what, m)
		}
	}
	good := release(t, me, "0.1.4")
	try("signed with another key", good, release(t, thief, "0.1.5"))
	swapped := release(t, me, "0.1.5")
	for n := range swapped.files {
		swapped.files[n] = archive("evil")
	}
	try("another archive", swapped)
	sums := release(t, me, "0.1.5")
	sums.sums = bytes.ReplaceAll(sums.sums, []byte("0"), []byte("1"))
	try("other sums", sums)
	// An older release, signed, dressed as a newer one.
	old := release(t, me, "0.1.4")
	dressed := &fakeRelease{tag: "v0.1.9", sums: old.sums, sig: old.sig, files: map[string][]byte{}}
	for _, b := range old.files {
		dressed.files["ratlines-0.1.9-linux-amd64.tar.gz"] = b
	}
	try("an older one under a new name", dressed)
	git := release(t, me, "0.1.5")
	git.sig = sign(t, me, "git", git.sums)
	try("signed for something else", git)
	// No key built in: nothing at all.
	s := github(t, good)
	if _, err := s.Latest(ctx); !errors.Is(err, ErrNoKey) {
		t.Errorf("no key: %v", err)
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.1.10", "0.1.9", true}, {"0.2.0", "0.1.99", true}, {"0.1.3", "0.1.3", false}, {"0.1.2", "0.1.3", false}, {"v0.1.4", "0.1.3", true}, {"0.1.4", "0.1.0-dev", false}} {
		if Newer(c.a, c.b) != c.want {
			t.Errorf("Newer(%s, %s)", c.a, c.b)
		}
	}
	if strings.Contains(Arch(), "/") {
		t.Error("arch")
	}
}
