// Package tpmkey keeps the key that seals this device's key files in the
// TPM (SHARING.md step 9: hardened hosts). The data key is sealed to the
// TPM's storage root key: the blob on disk opens only in this machine's
// TPM, so a copied disk or state directory is useless elsewhere. Unsealing
// runs over a salted, encrypted session, so the key never crosses the bus
// in the clear.
package tpmkey

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// Device is the kernel's TPM resource manager.
const Device = "/dev/tpmrm0"

// Available reports whether this machine has a TPM this process can use.
func Available() bool {
	f, err := os.OpenFile(Device, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func srk(t transport.TPM) (*tpm2.CreatePrimaryResponse, error) {
	return tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(t)
}

func flush(t transport.TPM, h tpm2.TPMHandle) { tpm2.FlushContext{FlushHandle: h}.Execute(t) }

// Seal seals data (at most 128 bytes) to t's storage root key and returns
// the blob to keep on disk.
func Seal(t transport.TPM, data []byte) ([]byte, error) {
	s, err := srk(t)
	if err != nil {
		return nil, fmt.Errorf("tpm: storage root key: %w", err)
	}
	defer flush(t, s.ObjectHandle)
	pub, err := s.OutPublic.Contents()
	if err != nil {
		return nil, err
	}
	rsp, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: s.ObjectHandle, Name: s.Name,
			Auth: tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptIn), tpm2.Salted(s.ObjectHandle, *pub))},
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: data})}},
		InPublic: tpm2.New2B(tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash, NameAlg: tpm2.TPMAlgSHA256,
			ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, UserWithAuth: true, NoDA: true}}),
	}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("tpm: seal: %w", err)
	}
	pubB, privB := tpm2.Marshal(rsp.OutPublic), tpm2.Marshal(rsp.OutPrivate)
	out := binary.BigEndian.AppendUint16([]byte("RLTPM1"), uint16(len(pubB)))
	out = append(out, pubB...)
	return append(out, privB...), nil
}

// Unseal opens a blob from Seal in t.
func Unseal(t transport.TPM, blob []byte) ([]byte, error) {
	if len(blob) < 8 || string(blob[:6]) != "RLTPM1" {
		return nil, errors.New("tpm: not a sealed key blob")
	}
	n := int(binary.BigEndian.Uint16(blob[6:8]))
	if len(blob) < 8+n {
		return nil, errors.New("tpm: truncated blob")
	}
	pubB, err := tpm2.Unmarshal[tpm2.TPM2BPublic](blob[8 : 8+n])
	if err != nil {
		return nil, err
	}
	privB, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](blob[8+n:])
	if err != nil {
		return nil, err
	}
	s, err := srk(t)
	if err != nil {
		return nil, fmt.Errorf("tpm: storage root key: %w", err)
	}
	defer flush(t, s.ObjectHandle)
	pub, err := s.OutPublic.Contents()
	if err != nil {
		return nil, err
	}
	l, err := tpm2.Load{ParentHandle: tpm2.AuthHandle{Handle: s.ObjectHandle, Name: s.Name, Auth: tpm2.PasswordAuth(nil)},
		InPrivate: *privB, InPublic: *pubB}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("tpm: this key was sealed by another TPM (or the TPM was cleared): %w", err)
	}
	defer flush(t, l.ObjectHandle)
	u, err := tpm2.Unseal{ItemHandle: tpm2.AuthHandle{Handle: l.ObjectHandle, Name: l.Name,
		Auth: tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptOut), tpm2.Salted(s.ObjectHandle, *pub))}}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("tpm: unseal: %w", err)
	}
	return u.OutData.Buffer, nil
}

// DataKey is the 32-byte key for this device's key files: unsealed from
// path if it exists, otherwise made, sealed and written there.
func DataKey(path string) ([]byte, error) {
	t, err := linuxtpm.Open(Device)
	if err != nil {
		return nil, fmt.Errorf("tpm: %w", err)
	}
	defer t.Close()
	if blob, err := os.ReadFile(path); err == nil {
		k, err := Unseal(t, blob)
		if err == nil && len(k) != 32 {
			err = errors.New("tpm: sealed key has the wrong size")
		}
		return k, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k := make([]byte, 32)
	rand.Read(k)
	blob, err := Seal(t, k)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		return nil, err
	}
	return k, nil
}
