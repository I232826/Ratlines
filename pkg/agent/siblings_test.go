package agent

import "testing"

// What the owner's stationary machines may do on a machine from afar.
func TestManageable(t *testing.T) {
	for _, c := range []struct {
		method, path string
		ok           bool
	}{
		{"GET", "/machine", true},
		{"PUT", "/machine/autopanic", true},
		{"PUT", "/machine/cert", true},
		{"POST", "/machine/restart", true},
		{"POST", "/machine/update", true},
		{"POST", "/machine/networks", true},
		{"DELETE", "/machine/networks/b", true},
		{"DELETE", "/machine/networks/b/x", false},
		{"POST", "/machine/recertify", false}, // only on the machine that holds the key
		{"POST", "/panic", false},
		{"POST", "/leave", false},
		{"GET", "/identity", false},
		{"POST", "/identity/backup", false},
		{"POST", "/pair", false},
		{"PUT", "/owner/settings", false},
	} {
		if got := manageable(c.method, c.path); got != c.ok {
			t.Errorf("%s %s: manageable=%v, want %v", c.method, c.path, got, c.ok)
		}
	}
}
