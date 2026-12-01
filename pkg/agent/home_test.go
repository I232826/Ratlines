package agent

import (
	"path/filepath"
	"testing"
)

func TestHomeBook(t *testing.T) {
	dir := t.TempDir()
	h := NewHomeBook(dir)
	if h.Known() {
		t.Fatal("home known from nothing")
	}
	h.Learn("aa:bb:cc:dd:ee:01")
	for i := 0; i < homeMax+3; i++ {
		h.Learn("aa:bb:cc:dd:ee:" + string(rune('a'+i)) + "0")
	}
	again := &HomeBook{Path: filepath.Join(dir, "home.json")}
	if !again.Known() || again.Has("aa:bb:cc:dd:ee:01") || !again.Has("aa:bb:cc:dd:ee:"+string(rune('a'+homeMax+2))+"0") {
		t.Fatal("home not kept, or the oldest not dropped")
	}
	// On this machine: a router, if it has one, is found (twice: the
	// first look may only ask for it).
	RouterMAC()
	t.Logf("router here: %q", RouterMAC())
}
