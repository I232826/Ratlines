package update

import "testing"

// The author's key is built in: without it nothing could be updated.
func TestReleaseKey(t *testing.T) {
	k, err := ReleaseKey()
	if err != nil || k.Type() != "ssh-ed25519" {
		t.Fatalf("release.pub: %v", err)
	}
}
