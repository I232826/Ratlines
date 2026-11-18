package main

import (
	"bufio"
	"bytes"
	"testing"
)

type got struct {
	frame []byte
	key   bool
}

func collect(t *testing.T, split func(*bufio.Reader, func([]byte, bool) error) error, stream []byte) []got {
	var out []got
	split(bufio.NewReader(bytes.NewReader(stream)), func(f []byte, k bool) error {
		out = append(out, got{append([]byte(nil), f...), k})
		return nil
	})
	return out
}

func TestSplitAV1(t *testing.T) {
	td := []byte{0x12, 0x00}             // temporal delimiter
	sh := []byte{0x0A, 0x01, 0xAA}       // sequence header, 1 byte
	fr := []byte{0x32, 0x02, 0xBB, 0xCC} // frame, 2 bytes
	var s []byte
	for _, p := range [][]byte{td, sh, fr, td, fr, td, sh, fr, td} {
		s = append(s, p...)
	}
	out := collect(t, splitAV1, s)
	if len(out) != 3 || !out[0].key || out[1].key || !out[2].key {
		t.Fatalf("units: %+v", out)
	}
	if !bytes.Equal(out[0].frame, append(append(append([]byte{}, td...), sh...), fr...)) || !bytes.Equal(out[1].frame, append(append([]byte{}, td...), fr...)) {
		t.Fatalf("unit bytes: %x / %x", out[0].frame, out[1].frame)
	}
}

func TestSplitH264(t *testing.T) {
	aud := []byte{0, 0, 0, 1, 0x09, 0xF0}
	sps := []byte{0, 0, 0, 1, 0x67, 0x42, 0x00}
	idr := []byte{0, 0, 1, 0x65, 0x88, 0x00, 0x00, 0x03, 0x01} // contains 00 00 03 (emulation prevention)
	p := []byte{0, 0, 1, 0x41, 0x9A, 0x00}
	var s []byte
	for _, x := range [][]byte{aud, sps, idr, aud, p, aud, p, aud} {
		s = append(s, x...)
	}
	out := collect(t, splitH264, s)
	if len(out) != 3 || !out[0].key || out[1].key || out[2].key {
		t.Fatalf("units: %d %+v", len(out), out)
	}
	want0 := append(append(append([]byte{}, aud...), sps...), idr...)
	if !bytes.Equal(out[0].frame, want0) || !bytes.Equal(out[1].frame, append(append([]byte{}, aud...), p...)) {
		t.Fatalf("unit bytes:\n%x\n%x", out[0].frame, out[1].frame)
	}
}
