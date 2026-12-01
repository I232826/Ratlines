package playsession

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Status is what the player sees over the picture while the launcher is
// busy without showing anything itself (Steam downloading its client:
// half a gigabyte, a black screen): flag 8, as JSON. What "" hides it.
type Status struct {
	What  string  `json:"what"`
	Frac  float64 `json:"frac"` // 0..1; < 0: no way to tell how far
	Error bool    `json:"error,omitempty"`
}

var steamDownloadRE = regexp.MustCompile(`Downloading update \(([\d,]+) of ([\d,]+) KB\)`)

// steamStatus reads one line of Steam's bootstrap log: what to show (ok
// false: nothing new).
func steamStatus(line string) (Status, bool) {
	if i := strings.Index(line, "] "); i >= 0 && strings.HasPrefix(line, "[") {
		line = line[i+2:]
	}
	switch {
	case steamDownloadRE.MatchString(line):
		m := steamDownloadRE.FindStringSubmatch(line)
		got, _ := strconv.ParseFloat(strings.ReplaceAll(m[1], ",", ""), 64)
		all, _ := strconv.ParseFloat(strings.ReplaceAll(m[2], ",", ""), 64)
		frac := -1.0
		if all > 0 {
			frac = got / all
		}
		return Status{What: "Steam is downloading its update", Frac: frac}, true
	case strings.HasPrefix(line, "Checking for available update"), strings.HasPrefix(line, "Checking for update"):
		return Status{What: "Steam is checking for updates", Frac: -1}, true
	case strings.HasPrefix(line, "Extracting package"), strings.HasPrefix(line, "Installing update"),
		strings.HasPrefix(line, "Cleaning up"):
		return Status{What: "Steam is installing its update", Frac: -1}, true
	case strings.HasPrefix(line, "Verifying installation"):
		return Status{What: "Steam is checking its files", Frac: -1}, true
	case strings.HasPrefix(line, "Update complete"), strings.HasPrefix(line, "Shutdown"):
		return Status{What: "Steam is starting", Frac: -1}, true
	case strings.HasPrefix(line, "Error: "):
		msg := strings.Join(strings.Fields(strings.TrimPrefix(line, "Error: ")), " ")
		if !strings.HasPrefix(msg, "Steam") {
			msg = "Steam: " + msg
		}
		return Status{What: msg, Frac: -1, Error: true}, true
	}
	return Status{}, false
}

// watchSetup tells the player what Steam's updater does (its log in
// $HOME), and clears it when the log goes quiet.
func watchSetup(ctx context.Context, send func(byte, []byte) error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	path := filepath.Join(home, ".local/share/Steam/logs/bootstrap_log.txt")
	tell := func(s Status) {
		b, _ := json.Marshal(s)
		send(8, b)
	}
	var off int64 = -1 // where we read up to (-1: start at the end)
	var shown bool
	var last time.Time
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		f, err := os.Open(path)
		if err == nil {
			fi, _ := f.Stat()
			if off < 0 || fi.Size() < off { // the start, or a new log
				if off < 0 && time.Since(fi.ModTime()) > time.Minute {
					off = fi.Size() // old news
				} else {
					off = 0
				}
			}
			f.Seek(off, io.SeekStart)
			sc := bufio.NewScanner(f)
			var latest *Status
			for sc.Scan() {
				off += int64(len(sc.Bytes())) + 1
				if s, ok := steamStatus(sc.Text()); ok {
					latest = &s
				}
			}
			f.Close()
			if latest != nil {
				tell(*latest)
				shown, last = true, time.Now()
			}
		}
		if shown && time.Since(last) > 15*time.Second {
			tell(Status{})
			shown = false
		}
	}
}
