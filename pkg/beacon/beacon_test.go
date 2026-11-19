package beacon

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"
)

func TestConversionMatches(t *testing.T) {
	for i := 0; i < 20; i++ {
		pub, priv, _ := ed25519.GenerateKey(nil)
		xp, err := X25519Public(pub)
		if err != nil {
			t.Fatal(err)
		}
		xs, _ := X25519Private(priv)
		if !bytes.Equal(xp.Bytes(), xs.PublicKey().Bytes()) {
			t.Fatal("converted public and private keys don't match")
		}
	}
}

func TestSealOpen(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	r := Report{Device: "laptop", At: time.Now().UTC().Truncate(time.Second), Addrs: []string{"192.168.1.23"}, RouterMAC: "aa:bb:cc:dd:ee:ff",
		WiFi: []WiFi{{SSID: "Café", Signal: 60}}}
	sealed, err := Seal(r, pub)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("laptop")) || bytes.Contains(sealed, []byte("Café")) {
		t.Fatal("plaintext in the sealed report")
	}
	got, err := Open(sealed, priv)
	if err != nil || got.Device != "laptop" || got.RouterMAC != r.RouterMAC || got.WiFi[0].SSID != "Café" {
		t.Fatalf("open: %v %+v", err, got)
	}
	_, other, _ := ed25519.GenerateKey(nil)
	if _, err := Open(sealed, other); err == nil {
		t.Fatal("another key opened it")
	}
}
