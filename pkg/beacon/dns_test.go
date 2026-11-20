package beacon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"testing"
	"time"
)

func TestDNSRoundTrip(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	owner, _, _ := ed25519.GenerateKey(nil)
	sealed, _ := Seal(Report{Device: "laptop", Addrs: []string{"wlan0 192.168.4.20/24"}, RouterMAC: "aa:bb:cc:dd:ee:ff"}, owner)
	at := time.Now().Unix()
	payload := DNSPayload(pub, at, ed25519.Sign(priv, SignedMessage(at, sealed)), sealed)
	names := DNSNames(payload, "lost.example.org")
	for _, n := range names {
		if len(n) > 253 {
			t.Fatalf("name too long: %d", len(n))
		}
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	a := &Assembler{Domain: "lost.example.org"}
	got := make(chan []byte, 1)
	go ServeDNS(pc, func(name string) {
		if p := a.Add(name); p != nil {
			got <- p
		}
	})
	SendDNS(context.Background(), names, pc.LocalAddr().String())
	select {
	case p := <-got:
		if !bytes.Equal(p, payload) {
			t.Fatal("payload differs")
		}
		k, at2, sig, s2, err := ParseDNSPayload(p)
		if err != nil || !bytes.Equal(k, pub) || at2 != at || !ed25519.Verify(pub, SignedMessage(at2, s2), sig) {
			t.Fatal("parsed payload doesn't verify")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("not reassembled")
	}
}
