package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/I232826/Ratlines/pkg/roles"
)

// A player's files in their space on a gaming machine: what they bring
// (a game's files, a launcher, mods, saves), and what they take home. It
// goes over the mesh in pieces of at most SpaceChunk, each request signed
// on its own, so a big file needs no memory and an interrupted upload
// goes on where it stopped. Only people who may play on the machine have
// a space there, and each reaches only their own (os.Root: no way out by
// "..", absolute paths or symlinks).

// SpaceChunk is the most one request carries: what a signed request may
// (coord: 1 MB). The app sends a few at once.
const SpaceChunk = 1 << 20

// SpaceEntry is a file or folder in a space.
type SpaceEntry struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	Dir      bool      `json:"dir,omitempty"`
	Modified time.Time `json:"modified"`
}

// SpaceView is GET /v1/space/{resource}?path=DIR.
type SpaceView struct {
	Path    string       `json:"path"`
	Used    int64        `json:"used"`
	Total   int64        `json:"total"` // 0: no limit of its own (this machine can't give one)
	Entries []SpaceEntry `json:"entries"`
}

// guestOf is the name of owner's space on this machine (as sessions use).
func guestOf(owner string) string {
	sum := sha256.Sum256([]byte(owner))
	return hex.EncodeToString(sum[:8])
}

// space handles /v1/space/{resource}[/file|/dir] for the caller.
func (h *JobHost) space(w http.ResponseWriter, r *http.Request, m roles.Member, owner, rest string) {
	resource, op, _ := strings.Cut(rest, "/")
	nw := h.N.Network()
	res, ok := nw.Policy.Resource(resource)
	if !ok || res.Play == nil || res.Device != h.N.Status().Name {
		http.Error(w, "no gaming here by that name", http.StatusNotFound)
		return
	}
	me, _ := nw.Device(h.N.Status().Name)
	if res.ClassOf(m, me.Owner) < 0 && (me.Owner == "" || m.Owner != me.Owner) {
		http.Error(w, "you don't play here", http.StatusForbidden)
		return
	}
	guest := guestOf(owner)
	data, err := h.Runner.DataDir(guest)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if h.Spaces != nil && h.Offers != nil {
		var gb, total int
		if off := h.Offers.Play(); off != nil {
			gb, total = off.SpaceGB, off.SpaceTotalGB
		}
		if err := h.Spaces.Ensure(guest, data, gb, total); err != nil {
			http.Error(w, "your space here: "+err.Error(), http.StatusInsufficientStorage)
			return
		}
	}
	root, err := os.OpenRoot(data)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer root.Close()
	var dirSt syscall.Stat_t
	syscall.Stat(data, &dirSt)
	q := r.URL.Query()
	p := cleanSpacePath(q.Get("path"))
	switch {
	case op == "" && r.Method == http.MethodGet:
		v := SpaceView{Path: p, Entries: []SpaceEntry{}}
		if h.Spaces != nil {
			v.Used, v.Total, _ = h.Spaces.Usage(data)
		}
		ents, err := fs.ReadDir(root.FS(), p)
		if err != nil {
			http.Error(w, "no such folder", http.StatusNotFound)
			return
		}
		for _, e := range ents {
			if p == "." && e.Name() == "lost+found" {
				continue // ext4's own, not theirs
			}
			fi, err := e.Info()
			if err != nil {
				continue
			}
			v.Entries = append(v.Entries, SpaceEntry{Name: e.Name(), Size: fi.Size(), Dir: e.IsDir(), Modified: fi.ModTime().UTC()})
		}
		sort.Slice(v.Entries, func(i, j int) bool {
			if v.Entries[i].Dir != v.Entries[j].Dir {
				return v.Entries[i].Dir
			}
			return strings.ToLower(v.Entries[i].Name) < strings.ToLower(v.Entries[j].Name)
		})
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	case op == "file" && r.Method == http.MethodGet:
		f, err := root.Open(p)
		if err != nil {
			http.Error(w, "no such file", http.StatusNotFound)
			return
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || fi.IsDir() {
			http.Error(w, "that's a folder", http.StatusBadRequest)
			return
		}
		off, _ := strconv.ParseInt(q.Get("offset"), 10, 64)
		n, _ := strconv.ParseInt(q.Get("length"), 10, 64)
		if n <= 0 || n > SpaceChunk {
			n = SpaceChunk
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Size", strconv.FormatInt(fi.Size(), 10))
		io.Copy(w, io.NewSectionReader(f, off, n))
	case op == "file" && r.Method == http.MethodPut:
		if p == "." {
			http.Error(w, "which file?", http.StatusBadRequest)
			return
		}
		off, _ := strconv.ParseInt(q.Get("offset"), 10, 64)
		flags := os.O_WRONLY | os.O_CREATE
		if off == 0 {
			flags |= os.O_TRUNC
		}
		if dir := path.Dir(p); dir != "." {
			root.MkdirAll(dir, 0o755)
			chownTree(root, dir, int(dirSt.Uid), int(dirSt.Gid))
		}
		f, err := root.OpenFile(p, flags, 0o644)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, err = io.Copy(io.NewOffsetWriter(f, off), io.LimitReader(r.Body, SpaceChunk+1))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		root.Lchown(p, int(dirSt.Uid), int(dirSt.Gid))
		if errors.Is(err, syscall.ENOSPC) {
			http.Error(w, "your space here is full", http.StatusInsufficientStorage)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case op == "file" && r.Method == http.MethodDelete:
		if p == "." {
			http.Error(w, "which file?", http.StatusBadRequest)
			return
		}
		if err := root.RemoveAll(p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case op == "dir" && r.Method == http.MethodPost:
		if err := root.MkdirAll(p, 0o755); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		chownTree(root, p, int(dirSt.Uid), int(dirSt.Gid))
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// cleanSpacePath is a path inside a space, relative ("." for its top).
func cleanSpacePath(p string) string {
	p = strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(p, "\\", "/")), "/")
	if p == "" {
		return "."
	}
	return p
}

// chownTree gives a folder (and its parents in the space) to the player.
func chownTree(root *os.Root, p string, uid, gid int) {
	for d := p; d != "." && d != "/" && d != ""; d = path.Dir(d) {
		root.Lchown(d, uid, gid)
	}
}

// --- the player's side

// SpaceRequest asks host's gaming space API (path: "/{resource}[/file|/dir]",
// query included) with body (at most a chunk).
func (c *JobClient) SpaceRequest(ctx context.Context, method, host, pathQuery string, body []byte) (*http.Response, error) {
	base, err := c.hostURL(host)
	if err != nil {
		return nil, err
	}
	if len(body) > SpaceChunk {
		return nil, fmt.Errorf("at most %d bytes at a time", SpaceChunk)
	}
	resp, err := c.Src.PeerRequest(ctx, method, base+"/v1/space"+pathQuery, body)
	return resp, reachErr(host, err)
}
