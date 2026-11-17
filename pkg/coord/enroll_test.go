package coord

import "testing"

func TestRegisterAllocatesAndRekeys(t *testing.T) {
	srv := NewServer(testNetwork(), "", "") // uses 10.44.0.1-.4

	ip, err := srv.Register("laptop", "keyLAPTOP1", []string{"desktop"}, "github:anyrat", "10.44.0.0/24")
	if err != nil || ip != "10.44.0.5" {
		t.Fatalf("got %q, %v; want the first free address 10.44.0.5", ip, err)
	}

	// Same identity re-enrolls (e.g. a reinstalled laptop): new key, same IP,
	// old key revoked.
	ip2, err := srv.Register("laptop", "keyLAPTOP2", []string{"desktop"}, "github:anyrat", "10.44.0.0/24")
	if err != nil || ip2 != ip {
		t.Fatalf("re-enroll: %q, %v", ip2, err)
	}
	n := srv.Network()
	if d, _ := n.Device("laptop"); d.PublicKey != "keyLAPTOP2" || !n.IsRevoked("keyLAPTOP1") {
		t.Error("re-enrollment should switch to the new key and revoke the old one")
	}

	// Someone else can't take over the name, nor a manually added device.
	if _, err := srv.Register("laptop", "keyEVIL", []string{"desktop"}, "github:mallory", "10.44.0.0/24"); err == nil {
		t.Error("another identity took over an enrolled name")
	}
	if _, err := srv.Register("srv", "keyEVIL", []string{"server"}, "github:anyrat", "10.44.0.0/24"); err == nil {
		t.Error("enrollment took over a manually configured device")
	}
	if _, err := srv.Register("x", "keyX", []string{"wizard"}, "github:anyrat", "10.44.0.0/24"); err == nil {
		t.Error("an undefined role was accepted")
	}
	if _, err := srv.Register("dup", "keySRV", []string{"desktop"}, "github:anyrat", "10.44.0.0/24"); err == nil {
		t.Error("an already enrolled WireGuard key was accepted under a new name")
	}
}

func TestRegisterRunsOutOfAddresses(t *testing.T) {
	srv := NewServer(Network{Policy: testNetwork().Policy}, "", "")
	// /30: hosts .1 and .2 only.
	for i, want := range []string{"10.9.0.1", "10.9.0.2"} {
		ip, err := srv.Register(string(rune('a'+i)), "k"+string(rune('a'+i)), []string{"desktop"}, "github:x", "10.9.0.0/30")
		if err != nil || ip != want {
			t.Fatalf("got %q %v, want %s", ip, err, want)
		}
	}
	if _, err := srv.Register("c", "kc", []string{"desktop"}, "github:x", "10.9.0.0/30"); err == nil {
		t.Error("allocated past the end of the prefix")
	}
}
