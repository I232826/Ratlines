// Package tpmseal is a machine's seal in its TPM 2.0 (co-ownership): a fuse
// that only goes one way, and proof of the machine's state that only its
// TPM can make.
//
// The fuse is a counter in the TPM: it can be raised, never lowered, and a
// new one in its place starts above every count there was. Sealing notes
// its value; any other value, or none, is a broken seal. The proof is
// signed by a key that can't leave the TPM and is gone when the TPM is
// cleared: what the machine booted (firmware, its drivers, boot loader and
// kernel, Secure Boot) and the fuse.
package tpmseal

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	fuse = tpm2.TPMHandle(0x0180524C)
)

// PCRs are what the machine booted: firmware (0), its option ROMs (2), the
// boot loader and what it starts (4), Secure Boot (7). Others change by
// themselves (a boot menu's own notes).
var PCRs = []uint{0, 2, 4, 7}

// Baseline is a machine's state when it was sealed.
type Baseline struct {
	Key  []byte `json:"key"`  // the TPM's signing key, public
	PCR  []byte `json:"pcr"`  // digest over PCRs
	Fuse []byte `json:"fuse"` // the counter
	Name []byte `json:"name"` // the counter's own name (what kind it is)
}

// Proof is a machine's answer to a nonce.
type Proof struct {
	Quote    []byte `json:"quote"`
	QuoteSig []byte `json:"quote_sig"`
	Fuse     []byte `json:"fuse"`
	FuseSig  []byte `json:"fuse_sig"`
}

var keyTemplate = tpm2.TPMTPublic{
	Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true,
		NoDA: true, Restricted: true, SignEncrypt: true},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		Scheme: tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256})},
		CurveID: tpm2.TPMECCNistP256,
	}),
	// Its own key, not one other software makes from the same template.
	Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{X: tpm2.TPM2BECCParameter{Buffer: pad("ratlines-seal")}, Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)}}),
}

func pad(s string) []byte { return append([]byte(s), make([]byte, 32-len(s))...) }

func key(t transport.TPM) (*tpm2.CreatePrimaryResponse, error) {
	r, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(keyTemplate)}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("tpm: signing key: %w", err)
	}
	return r, nil
}

func flush(t transport.TPM, h tpm2.TPMHandle) { tpm2.FlushContext{FlushHandle: h}.Execute(t) }

func selection() tpm2.TPMLPCRSelection {
	return tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(PCRs...)}}}
}

func pcrDigest(t transport.TPM) ([]byte, error) {
	r, err := tpm2.PCRRead{PCRSelectionIn: selection()}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("tpm: %w", err)
	}
	if len(r.PCRValues.Digests) != len(PCRs) {
		return nil, errors.New("tpm: it doesn't measure what's booted (no SHA-256 bank)")
	}
	h := sha256.New()
	for _, d := range r.PCRValues.Digests {
		h.Write(d.Buffer)
	}
	return h.Sum(nil), nil
}

type nv struct {
	name  tpm2.TPM2BName
	size  uint16
	value []byte
}

// counter reads the fuse (nil: there is none).
func counter(t transport.TPM) (*nv, error) {
	p, err := tpm2.NVReadPublic{NVIndex: fuse}.Execute(t)
	if err != nil {
		if errors.Is(err, tpm2.TPMRCHandle) {
			return nil, nil
		}
		return nil, fmt.Errorf("tpm: fuse: %w", err)
	}
	pub, err := p.NVPublic.Contents()
	if err != nil {
		return nil, err
	}
	if pub.Attributes.NT != tpm2.TPMNTCounter {
		return nil, errors.New("tpm: something else is where the fuse belongs")
	}
	n := &nv{name: p.NVName, size: pub.DataSize}
	if !pub.Attributes.Written {
		return n, nil
	}
	r, err := tpm2.NVRead{AuthHandle: auth(n), NVIndex: named(n), Size: pub.DataSize}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("tpm: fuse: %w", err)
	}
	n.value = r.Data.Buffer
	return n, nil
}

func named(n *nv) tpm2.NamedHandle { return tpm2.NamedHandle{Handle: fuse, Name: n.name} }
func auth(n *nv) tpm2.AuthHandle {
	return tpm2.AuthHandle{Handle: fuse, Name: n.name, Auth: tpm2.PasswordAuth(nil)}
}

func raise(t transport.TPM, n *nv) error {
	if _, err := (tpm2.NVIncrement{AuthHandle: auth(n), NVIndex: named(n)}).Execute(t); err != nil {
		return fmt.Errorf("tpm: fuse: %w", err)
	}
	return nil
}

// Measure is the machine's state now; it makes the fuse if there is none
// (sealing only).
func Measure(t transport.TPM) (Baseline, error) {
	n, err := counter(t)
	if err != nil {
		return Baseline{}, err
	}
	if n == nil {
		if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex: fuse, NameAlg: tpm2.TPMAlgSHA256, DataSize: 8,
			Attributes: tpm2.TPMANV{NT: tpm2.TPMNTCounter, AuthRead: true, AuthWrite: true, OwnerRead: true, NoDA: true}})}).Execute(t); err != nil {
			return Baseline{}, fmt.Errorf("tpm: fuse: %w", err)
		}
		if n, err = counter(t); err != nil || n == nil {
			return Baseline{}, fmt.Errorf("tpm: the fuse wasn't made: %v", err)
		}
	}
	if n.value == nil { // raised once, it has a value (and its final name)
		if err := raise(t, n); err != nil {
			return Baseline{}, err
		}
	}
	return now(t)
}

func now(t transport.TPM) (Baseline, error) {
	n, err := counter(t)
	if err != nil {
		return Baseline{}, err
	}
	if n == nil || n.value == nil {
		return Baseline{}, errors.New("tpm: the fuse is gone")
	}
	k, err := key(t)
	if err != nil {
		return Baseline{}, err
	}
	defer flush(t, k.ObjectHandle)
	d, err := pcrDigest(t)
	if err != nil {
		return Baseline{}, err
	}
	return Baseline{Key: tpm2.Marshal(k.OutPublic), PCR: d, Fuse: n.value, Name: n.name.Buffer}, nil
}

// Check compares the machine with b: what's different ("": nothing).
func Check(t transport.TPM, b Baseline) (string, error) {
	n, err := counter(t)
	switch {
	case err != nil:
		return "", err
	case n == nil || n.value == nil:
		return "the TPM's fuse is gone: it was cleared or replaced", nil
	case !bytes.Equal(n.value, b.Fuse) || !bytes.Equal(n.name.Buffer, b.Name):
		return "the fuse is blown", nil
	}
	c, err := now(t)
	if err != nil {
		return "", err
	}
	switch {
	case !bytes.Equal(c.Key, b.Key):
		return "the TPM was cleared or replaced", nil
	case !bytes.Equal(c.PCR, b.PCR):
		return "it booted something else (firmware, boot loader, kernel or Secure Boot)", nil
	}
	return "", nil
}

// Blow breaks the seal for good. A fuse blown before is left as it is.
func Blow(t transport.TPM, b Baseline) error {
	n, err := counter(t)
	if err != nil {
		return err
	}
	if n == nil || !bytes.Equal(n.value, b.Fuse) {
		return nil
	}
	return raise(t, n)
}

// Prove answers nonce.
func Prove(t transport.TPM, nonce []byte) (Proof, error) {
	n, err := counter(t)
	if err != nil {
		return Proof{}, err
	}
	if n == nil || n.value == nil {
		return Proof{}, errors.New("tpm: the fuse is gone")
	}
	k, err := key(t)
	if err != nil {
		return Proof{}, err
	}
	defer flush(t, k.ObjectHandle)
	sign := tpm2.AuthHandle{Handle: k.ObjectHandle, Name: k.Name, Auth: tpm2.PasswordAuth(nil)}
	scheme := tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgECDSA, Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: tpm2.TPMAlgSHA256})}
	q, err := tpm2.Quote{SignHandle: sign, QualifyingData: tpm2.TPM2BData{Buffer: nonce}, InScheme: scheme, PCRSelect: selection()}.Execute(t)
	if err != nil {
		return Proof{}, fmt.Errorf("tpm: quote: %w", err)
	}
	c, err := tpm2.NVCertify{SignHandle: sign, AuthHandle: auth(n), NVIndex: named(n), QualifyingData: tpm2.TPM2BData{Buffer: nonce}, InScheme: scheme, Size: n.size}.Execute(t)
	if err != nil {
		return Proof{}, fmt.Errorf("tpm: fuse: %w", err)
	}
	return Proof{Quote: q.Quoted.Bytes(), QuoteSig: tpm2.Marshal(q.Signature), Fuse: c.CertifyInfo.Bytes(), FuseSig: tpm2.Marshal(c.Signature)}, nil
}

// Verify checks a proof against the state the machine was sealed in: ""
// if it's as then, or what's different. An error is no proof at all.
func Verify(p Proof, nonce []byte, b Baseline) (string, error) {
	pub, err := publicKey(b.Key)
	if err != nil {
		return "", err
	}
	q, err := attest(pub, p.Quote, p.QuoteSig, nonce, tpm2.TPMSTAttestQuote)
	if err != nil {
		return "", err
	}
	info, err := q.Attested.Quote()
	if err != nil {
		return "", err
	}
	if !bytes.Equal(tpm2.Marshal(info.PCRSelect), tpm2.Marshal(selection())) {
		return "", errors.New("the proof is about something else")
	}
	c, err := attest(pub, p.Fuse, p.FuseSig, nonce, tpm2.TPMSTAttestNV)
	if err != nil {
		return "", err
	}
	nvi, err := c.Attested.NV()
	if err != nil {
		return "", err
	}
	switch {
	case !bytes.Equal(nvi.IndexName.Buffer, b.Name) || nvi.Offset != 0 || !bytes.Equal(nvi.NVContents.Buffer, b.Fuse):
		return "the fuse is blown", nil
	case !bytes.Equal(info.PCRDigest.Buffer, b.PCR):
		return "it booted something else (firmware, boot loader, kernel or Secure Boot)", nil
	}
	return "", nil
}

func publicKey(raw []byte) (*ecdsa.PublicKey, error) {
	p2, err := tpm2.Unmarshal[tpm2.TPM2BPublic](raw)
	if err != nil {
		return nil, err
	}
	p, err := p2.Contents()
	if err != nil {
		return nil, err
	}
	// Only a key that can't leave its TPM and signs nothing but what the
	// TPM itself says.
	a := p.ObjectAttributes
	if p.Type != tpm2.TPMAlgECC || !a.FixedTPM || !a.FixedParent || !a.Restricted || !a.SignEncrypt || a.Decrypt {
		return nil, errors.New("that isn't a TPM's own signing key")
	}
	pt, err := p.Unique.ECC()
	if err != nil {
		return nil, err
	}
	k := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(pt.X.Buffer), Y: new(big.Int).SetBytes(pt.Y.Buffer)}
	if !k.Curve.IsOnCurve(k.X, k.Y) {
		return nil, errors.New("that isn't a key")
	}
	return k, nil
}

// attest checks one signed statement of a TPM.
func attest(pub *ecdsa.PublicKey, raw, sigRaw, nonce []byte, kind tpm2.TPMISTAttest) (*tpm2.TPMSAttest, error) {
	sig, err := tpm2.Unmarshal[tpm2.TPMTSignature](sigRaw)
	if err != nil {
		return nil, err
	}
	s, err := sig.Signature.ECDSA()
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(raw)
	if !ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(s.SignatureR.Buffer), new(big.Int).SetBytes(s.SignatureS.Buffer)) {
		return nil, errors.New("the proof isn't signed by the machine's TPM")
	}
	a, err := tpm2.Unmarshal[tpm2.TPMSAttest](raw)
	if err != nil {
		return nil, err
	}
	if a.Magic != tpm2.TPMGeneratedValue || a.Type != kind {
		return nil, errors.New("the proof isn't a TPM's statement of that kind")
	}
	if !bytes.Equal(a.ExtraData.Buffer, nonce) {
		return nil, errors.New("the proof is an old one")
	}
	return a, nil
}

// Count is a fuse's value as a number (to show).
func Count(v []byte) uint64 {
	if len(v) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(v)
}
