// Package update finds, checks and fetches Ratlines' releases on GitHub.
package update

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Repo is where releases are.
const Repo = "I232826/Ratlines"

const (
	maxList    = 4 << 20
	maxSums    = 64 << 10
	maxArchive = 300 << 20
	maxAgent   = 300 << 20
)

// Source is where releases come from, and who signs them.
type Source struct {
	API  string // GitHub's, unless testing
	HTTP *http.Client
	Key  ssh.PublicKey
	Arch string // as archives name it; "": this machine's
}

// Release is a signed release with a build for this machine.
type Release struct {
	Version   string    `json:"version"` // "0.1.4"
	URL       string    `json:"url"`
	Notes     string    `json:"notes,omitempty"`
	Published time.Time `json:"published"`

	file, from, sum string
}

// ErrNone: no signed release for this machine yet.
var ErrNone = errors.New("no signed release for this machine on GitHub yet")

// Arch is this machine's processor as the archives name it.
func Arch() string {
	if runtime.GOARCH == "arm" {
		return "armv7"
	}
	return runtime.GOARCH
}

var tagRE = regexp.MustCompile(`^v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})$`)

// Parse reads a release's version; ok false: it's no release (a
// development build).
func Parse(v string) (n [3]int, ok bool) {
	m := tagRE.FindStringSubmatch(v)
	if m == nil {
		return n, false
	}
	for i := range n {
		n[i], _ = strconv.Atoi(m[i+1])
	}
	return n, true
}

// Newer: release a is newer than release b.
func Newer(a, b string) bool {
	x, ok := Parse(a)
	y, ok2 := Parse(b)
	if !ok || !ok2 {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

func (s Source) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	resp, err := s.open(ctx, url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("GitHub's answer is too long")
	}
	return b, err
}

func (s Source) open(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ratlines")
	hc := s.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GitHub can't be reached: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	return resp, nil
}

// Latest is the newest release signed and built for this machine. A
// newest one that isn't signed right is an error, not passed over.
func (s Source) Latest(ctx context.Context) (*Release, error) {
	if s.Key == nil {
		return nil, ErrNoKey
	}
	api := s.API
	if api == "" {
		api = "https://api.github.com"
	}
	raw, err := s.get(ctx, api+"/repos/"+Repo+"/releases?per_page=30", maxList)
	if err != nil {
		return nil, err
	}
	var list []struct {
		Tag       string    `json:"tag_name"`
		Draft     bool      `json:"draft"`
		URL       string    `json:"html_url"`
		Body      string    `json:"body"`
		Published time.Time `json:"published_at"`
		Assets    []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("GitHub's list of releases: %w", err)
	}
	arch := s.Arch
	if arch == "" {
		arch = Arch()
	}
	var best *Release
	var sumsURL, sigURL string
	for _, r := range list {
		if _, ok := Parse(r.Tag); !ok || r.Draft {
			continue
		}
		v := strings.TrimPrefix(r.Tag, "v")
		file := fmt.Sprintf("ratlines-%s-linux-%s.tar.gz", v, arch)
		at := map[string]string{}
		for _, a := range r.Assets {
			at[a.Name] = a.URL
		}
		if at["SHA256SUMS"] == "" || at["SHA256SUMS.sig"] == "" || at[file] == "" || best != nil && !Newer(v, best.Version) {
			continue // from before releases were signed, or not for this machine
		}
		best = &Release{Version: v, URL: r.URL, Notes: r.Body, Published: r.Published, file: file, from: at[file]}
		sumsURL, sigURL = at["SHA256SUMS"], at["SHA256SUMS.sig"]
	}
	if best == nil {
		return nil, ErrNone
	}
	sums, err := s.get(ctx, sumsURL, maxSums)
	if err != nil {
		return nil, err
	}
	sig, err := s.get(ctx, sigURL, maxSums)
	if err != nil {
		return nil, err
	}
	if err := VerifySSH(s.Key, Namespace, sums, sig); err != nil {
		return nil, err
	}
	// The file's name carries the version, so an older release's signed
	// sums can't stand in for a newer one's.
	for _, line := range strings.Split(string(sums), "\n") {
		if f := strings.Fields(line); len(f) == 2 && strings.TrimPrefix(f[1], "*") == best.file {
			best.sum = f[0]
		}
	}
	if best.sum == "" {
		return nil, ErrSignature
	}
	return best, nil
}

// Fetch downloads r's archive to dest, which is there only if it's what
// was signed.
func (s Source) Fetch(ctx context.Context, r *Release, dest string) error {
	resp, err := s.open(ctx, r.from)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(dest+".part", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxArchive))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != r.sum {
		err = errors.New("the download isn't what was signed: not installed")
	}
	if err == nil {
		err = os.Rename(dest+".part", dest)
	}
	if err != nil {
		os.Remove(dest + ".part")
	}
	return err
}

// Agent writes the agent in archive to dest.
func Agent(archive, dest string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		hd, err := tr.Next()
		if err != nil {
			return fmt.Errorf("no agent in the release: %w", err)
		}
		if path.Clean(hd.Name) != "ratlines-agent" || hd.Typeflag != tar.TypeReg {
			continue
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			return err
		}
		n, err := io.Copy(out, io.LimitReader(tr, maxAgent))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err == nil && n != hd.Size {
			err = errors.New("the agent in the release is cut off")
		}
		return err
	}
}
