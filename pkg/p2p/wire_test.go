package p2p

import "testing"

// Names on the wire never change with the code around them (a module
// rename once changed the topic, and an updated device heard no one).
func TestWireNames(t *testing.T) {
	if deviceTopic != "ratlines/devices/v1" {
		t.Fatalf("device topic is %q: older devices won't hear this one", deviceTopic)
	}
}
