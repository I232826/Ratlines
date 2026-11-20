// Package onion is onion routing inside the mesh (SHARING.md 8b):
// circuits of relays with layered encryption, and hidden services, so a
// client and a service never learn each other's address.
//
// Each hop of a circuit is a link: the client and the relay agree on keys
// from the client's fresh key, the relay's static key and the relay's
// fresh key (so only that relay can answer, and old traffic stays sealed
// if a key leaks later), then talk in AEAD frames. A circuit is links
// nested in each other: the client speaks to the second relay through the
// first, to the third through both.
package onion

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const maxFrame = 16 << 10

// Stream is one link's encrypted, framed byte stream.
type Stream struct {
	rw           io.ReadWriter
	closer       io.Closer
	send, recv   cipher.AEAD
	sendN, recvN uint64
	wmu, rmu     sync.Mutex
	buf          []byte
}

func nonce(n uint64) []byte {
	b := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(b[4:], n)
	return b
}

func keys(secret, salt []byte, client bool) (send, recv cipher.AEAD) {
	k := make([]byte, 64)
	io.ReadFull(hkdf.New(sha256.New, secret, salt, []byte("ratlines-onion-link")), k)
	a, _ := chacha20poly1305.New(k[:32])
	b, _ := chacha20poly1305.New(k[32:])
	if client {
		return a, b
	}
	return b, a
}

// Client runs the client side of a link over rw with the relay whose
// static key is relay.
func Client(rw io.ReadWriter, relay *ecdh.PublicKey) (*Stream, error) {
	eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := rw.Write(eph.PublicKey().Bytes()); err != nil {
		return nil, err
	}
	reph := make([]byte, 32)
	if _, err := io.ReadFull(rw, reph); err != nil {
		return nil, err
	}
	rpub, err := ecdh.X25519().NewPublicKey(reph)
	if err != nil {
		return nil, err
	}
	s1, err := eph.ECDH(relay)
	if err != nil {
		return nil, err
	}
	s2, err := eph.ECDH(rpub)
	if err != nil {
		return nil, err
	}
	salt := append(append(append([]byte{}, eph.PublicKey().Bytes()...), reph...), relay.Bytes()...)
	st := &Stream{rw: rw}
	st.send, st.recv = keys(append(s1, s2...), salt, true)
	if c, ok := rw.(io.Closer); ok {
		st.closer = c
	}
	return st, nil
}

// Server runs the relay's side of a link with its static key.
func Server(rw io.ReadWriter, static *ecdh.PrivateKey) (*Stream, error) {
	ceph := make([]byte, 32)
	if _, err := io.ReadFull(rw, ceph); err != nil {
		return nil, err
	}
	cpub, err := ecdh.X25519().NewPublicKey(ceph)
	if err != nil {
		return nil, err
	}
	eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := rw.Write(eph.PublicKey().Bytes()); err != nil {
		return nil, err
	}
	s1, err := static.ECDH(cpub)
	if err != nil {
		return nil, err
	}
	s2, err := eph.ECDH(cpub)
	if err != nil {
		return nil, err
	}
	salt := append(append(append([]byte{}, ceph...), eph.PublicKey().Bytes()...), static.PublicKey().Bytes()...)
	st := &Stream{rw: rw}
	st.send, st.recv = keys(append(s1, s2...), salt, false)
	if c, ok := rw.(io.Closer); ok {
		st.closer = c
	}
	return st, nil
}

// WriteFrame sends one frame.
func (s *Stream) WriteFrame(p []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	ct := s.send.Seal(nil, nonce(s.sendN), p, nil)
	s.sendN++
	hdr := binary.BigEndian.AppendUint32(nil, uint32(len(ct)))
	_, err := s.rw.Write(append(hdr, ct...))
	return err
}

// ReadFrame reads one frame.
func (s *Stream) ReadFrame() ([]byte, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(s.rw, hdr); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr)
	if n > maxFrame+64 {
		return nil, errors.New("onion: frame too large")
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(s.rw, ct); err != nil {
		return nil, err
	}
	p, err := s.recv.Open(nil, nonce(s.recvN), ct, nil)
	if err != nil {
		return nil, fmt.Errorf("onion: bad frame (wrong key?): %w", err)
	}
	s.recvN++
	return p, nil
}

// Write sends p as frames.
func (s *Stream) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		k := min(len(p), maxFrame)
		if err := s.WriteFrame(p[:k]); err != nil {
			return n, err
		}
		n += k
		p = p[k:]
	}
	return n, nil
}

// Read reads the stream's bytes.
func (s *Stream) Read(p []byte) (int, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for len(s.buf) == 0 {
		f, err := s.ReadFrame()
		if err != nil {
			return 0, err
		}
		s.buf = f
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

// Close closes what the stream runs over.
func (s *Stream) Close() error {
	if s.closer != nil {
		return s.closer.Close()
	}
	return nil
}
