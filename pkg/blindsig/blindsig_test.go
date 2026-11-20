package blindsig

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func TestBlindSignature(t *testing.T) {
	priv, _ := rsa.GenerateKey(rand.Reader, Bits)
	msg := []byte("token-0001")
	blinded, r, err := Blind(&priv.PublicKey, msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blinded, msg) {
		t.Fatal("the message shows through")
	}
	bs, err := Sign(priv, blinded)
	if err != nil {
		t.Fatal(err)
	}
	sig := Unblind(&priv.PublicKey, bs, r)
	if !Verify(&priv.PublicKey, msg, sig) {
		t.Fatal("valid signature refused")
	}
	if bytes.Equal(sig, bs) {
		t.Fatal("the signature equals what the signer saw: linkable")
	}
	if Verify(&priv.PublicKey, []byte("token-0002"), sig) {
		t.Fatal("signature valid for another message")
	}
	other, _ := rsa.GenerateKey(rand.Reader, Bits)
	if Verify(&other.PublicKey, msg, sig) {
		t.Fatal("valid under another key")
	}
}
