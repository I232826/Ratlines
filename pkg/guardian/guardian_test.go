package guardian

import (
	"bytes"
	"testing"
	"time"

	"ratlines/pkg/cert"
)

func TestGF(t *testing.T) {
	for a := 1; a < 256; a++ {
		if gfMul(byte(a), gfInv(byte(a))) != 1 {
			t.Fatalf("inverse of %d is wrong", a)
		}
	}
	if gfMul(0x57, 0x83) != 0xc1 { // known AES product
		t.Fatal("gfMul(0x57, 0x83) != 0xc1")
	}
}

func TestShamirAnyK(t *testing.T) {
	secret := []byte("the owner's signing key, nothing less")
	shares, err := split(secret, 3, 5)
	if err != nil {
		t.Fatal(err)
	}
	for _, idx := range [][]int{{0, 1, 2}, {0, 2, 4}, {1, 3, 4}, {2, 3, 4}} {
		xs, ys := []byte{}, [][]byte{}
		for _, i := range idx {
			xs, ys = append(xs, byte(i+1)), append(ys, shares[i])
		}
		got, err := combine(xs, ys)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("subset %v: %q, %v", idx, got, err)
		}
	}
	got, _ := combine([]byte{1, 2}, [][]byte{shares[0], shares[1]})
	if bytes.Equal(got, secret) {
		t.Fatal("k-1 shares recovered the secret")
	}
}

func owner(t *testing.T) *cert.OwnerIdentity {
	anchor, _ := cert.NewSigningIdentity()
	key, _ := cert.NewSigningIdentity()
	oc, err := cert.SignOwnerCert(cert.Owner{ID: "login:o1", Name: "rat"}, key.PublicKeyHex(), []string{"desktop"}, time.Time{}, anchor)
	if err != nil {
		t.Fatal(err)
	}
	return &cert.OwnerIdentity{Key: key, Cert: oc}
}

func TestRecovery(t *testing.T) {
	o := owner(t)
	zk := bytes.Repeat([]byte{7}, 32)
	shares, err := Split(o, zk, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	rk, _ := NewRecoveryKey()
	var got []Share
	for _, s := range []Share{shares[2], shares[0]} {
		sealed, err := Seal(s, rk.PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		opened, err := Open(sealed, rk)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, opened)
	}
	if _, err := Combine(got[:1]); err == nil {
		t.Fatal("one share recovered the key")
	}
	back, err := Combine(got)
	if err != nil || back.Owner.Key.PublicKeyHex() != o.Key.PublicKeyHex() || !bytes.Equal(back.ZKKey, zk) {
		t.Fatalf("combine: %v", err)
	}
	// Sealed to someone else's key: unreadable.
	other, _ := NewRecoveryKey()
	sealed, _ := Seal(shares[1], other.PublicKey().Bytes())
	if _, err := Open(sealed, rk); err == nil {
		t.Fatal("opened a share sealed to another key")
	}
	// A swapped recovery key shows a different code.
	if Code(rk.PublicKey().Bytes()) == Code(other.PublicKey().Bytes()) {
		t.Fatal("codes collide")
	}
	if NormalizeCode(" abc def") != "ABC-DEF" {
		t.Fatal("NormalizeCode")
	}
}

func TestStore(t *testing.T) {
	st := Store{Dir: t.TempDir()}
	shares, _ := Split(owner(t), nil, 2, 2)
	if err := st.Put(Held{Share: shares[0], From: "laptop"}); err != nil {
		t.Fatal(err)
	}
	if l := st.List(); len(l) != 1 || l[0].Y != nil || l[0].From != "laptop" {
		t.Fatalf("list: %+v", l)
	}
	if h, err := st.Get("login:o1"); err != nil || !bytes.Equal(h.Y, shares[0].Y) {
		t.Fatalf("get: %v", err)
	}
	if _, err := st.Get("../login:o1"); err == nil {
		t.Fatal("found under another name")
	}
	st.Drop("login:o1")
	if len(st.List()) != 0 {
		t.Fatal("drop")
	}
}
