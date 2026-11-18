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

func TestOggPackets(t *testing.T) {
	page := func(lacing []byte, data []byte) []byte {
		h := []byte("OggS\x00\x00")
		h = append(h, make([]byte, 20)...) // granule, serial, sequence, crc
		h = append(h, byte(len(lacing)))
		return append(append(h, lacing...), data...)
	}
	big := bytes.Repeat([]byte{7}, 300) // spans two lacing values
	var s []byte
	s = append(s, page([]byte{3, 255, 45}, append([]byte("abc"), big...))...)
	s = append(s, page([]byte{2}, []byte("xy"))...)
	var got [][]byte
	oggPackets(bufio.NewReader(bytes.NewReader(s)), func(p []byte) error {
		got = append(got, append([]byte(nil), p...))
		return nil
	})
	if len(got) != 3 || string(got[0]) != "abc" || !bytes.Equal(got[1], big) || string(got[2]) != "xy" {
		t.Fatalf("packets: %d %q", len(got), got)
	}
}
