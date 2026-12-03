package pair

import (
	"strings"
	"testing"
)

func TestShortCodes(t *testing.T) {
	s := NewShort()
	text := s.String()
	if f := strings.Fields(text); len(f) != 8 {
		t.Fatal(text)
	}
	// However it's typed: dashes, capitals, the first four letters.
	f := strings.Fields(text)
	for i := 0; i < 5; i++ {
		if len(f[i]) > 4 {
			f[i] = strings.ToUpper(f[i][:4])
		}
	}
	back, err := ParseShort(strings.Join(f, "-"))
	if err != nil || back != s {
		t.Fatal(err, back, s)
	}
	for _, bad := range []string{"abandon ability able about above 1 2", "abandon ability able about above 1 2 101", "abandon ability able about zzzz 1 2 3", "ratlines-pair:x"} {
		if _, err := ParseShort(bad); err == nil {
			t.Error("taken:", bad)
		}
	}
	long := "ratlines-invite:v2:H4sIAAAA"
	blob := s.Seal(long)
	if got, err := s.Open(blob); err != nil || got != long {
		t.Fatal(got, err)
	}
	other := NewShort()
	if _, err := other.Open(blob); err == nil {
		t.Fatal("opened with another code")
	}
	if string(s.ID()) == string(other.ID()) {
		t.Fatal("same name")
	}
	if Check([]byte("a"), []byte("b")) != Check([]byte("b"), []byte("a")) || len(strings.Fields(Check([]byte("a"), []byte("b")))) != 5 {
		t.Fatal("the check is the same on both sides")
	}
	if !LooksShort("maple otter river quartz lantern 47 9 100") || LooksShort("ratlines-pair:v2:x") {
		t.Fatal("LooksShort")
	}
}

func TestNearbyKeys(t *testing.T) {
	a, b, eve := NewNearbyKey(), NewNearbyKey(), NewNearbyKey()
	if a.Check(b.Public()) != b.Check(a.Public()) {
		t.Fatal("both screens show the same")
	}
	if a.Check(eve.Public()) == b.Check(a.Public()) {
		t.Fatal("someone in between shows another check")
	}
	box, err := a.SealFor(b.Public(), "ratlines-invite:v2:x")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := b.OpenFrom(a.Public(), box); err != nil || got != "ratlines-invite:v2:x" {
		t.Fatal(got, err)
	}
	if _, err := eve.OpenFrom(a.Public(), box); err == nil {
		t.Fatal("opened by someone else")
	}
	kind, body := ReadMessage(Message("hello", Hello{ID: "x"}))
	if kind != "hello" || !strings.Contains(string(body), `"x"`) {
		t.Fatal(kind, string(body))
	}
}
