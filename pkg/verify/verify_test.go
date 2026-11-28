package verify

import (
	"testing"
	"time"

	"github.com/I232826/ratlines/pkg/cert"
)

func TestEscrowNeedsBothHalves(t *testing.T) {
	e, err := SealRecord(Record{RealName: "Erika Mustermann", Address: "Musterstr. 1, Berlin", At: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	r, err := OpenRecord(e.Sealed, e.KV, e.KC)
	if err != nil || r.RealName != "Erika Mustermann" {
		t.Fatalf("open: %v %+v", err, r)
	}
	zero := make([]byte, 32)
	if _, err := OpenRecord(e.Sealed, e.KV, zero); err == nil {
		t.Fatal("opened with the verifier's half alone")
	}
	if _, err := OpenRecord(e.Sealed, zero, e.KC); err == nil {
		t.Fatal("opened with the person's half alone")
	}
}

func TestStatement(t *testing.T) {
	k, _ := cert.NewSigningIdentity()
	s := Statement{Subject: "login:a", SubjectKey: "aa", Verifier: "login:v", At: 1}
	s.Sign(k)
	if s.Check() != nil {
		t.Fatal("valid statement refused")
	}
	s.Subject = "login:b"
	if s.Check() == nil {
		t.Fatal("altered statement accepted")
	}
}
