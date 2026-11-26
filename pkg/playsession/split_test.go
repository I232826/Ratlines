package playsession

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"testing"
)

func gdpPacket(typ uint16, flags uint16, payload []byte) []byte {
	h := make([]byte, 62)
	h[0], h[1] = 1, 0
	binary.BigEndian.PutUint16(h[4:], typ)
	binary.BigEndian.PutUint32(h[6:], uint32(len(payload)))
	binary.BigEndian.PutUint16(h[42:], flags)
	return append(h, payload...)
}

func TestReadGDP(t *testing.T) {
	var s []byte
	s = append(s, gdpPacket(0x284e, 0, []byte("stream-start event"))...)
	s = append(s, gdpPacket(2, 0, []byte("video/x-av1"))...)
	s = append(s, gdpPacket(1, 0, []byte("KEYFRAME"))...)
	s = append(s, gdpPacket(1, 0x2000, []byte("delta"))...)
	type got struct {
		b   string
		key bool
	}
	var out []got
	readGDP(bufio.NewReader(bytes.NewReader(s)), func(b []byte, key bool) error {
		out = append(out, got{string(b), key})
		return nil
	})
	if len(out) != 2 || out[0] != (got{"KEYFRAME", true}) || out[1] != (got{"delta", false}) {
		t.Fatalf("%+v", out)
	}
}
