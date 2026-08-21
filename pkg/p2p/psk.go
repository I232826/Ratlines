package p2p

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
)

// PSKLength is the byte length of a libp2p private-network key.
const PSKLength = 32

// GeneratePSK returns a new random network key as a hex string. Every
// node in a Ratlines network must share this value; libp2p refuses to
// speak to hosts that do not hold it.
//
// This is a shared secret, so it cannot distinguish one device from
// another — it answers "is this host part of the network at all", not
// "which device is this". It stands in for the per-device certificates
// issued at enrollment (ARCHITECTURE.md §2), which are not built yet.
func GeneratePSK() (string, error) {
	buf := make([]byte, PSKLength)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("p2p: generate psk: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// ParsePSK decodes a hex network key into the raw 32 bytes libp2p's
// PrivateNetwork option expects. (The "/key/swarm/psk/1.0.0/" envelope
// seen in swarm.key files is a file format that decodes to these same
// bytes; libp2p wants the decoded form.)
func ParsePSK(hexKey string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexKey))
	if err != nil {
		return nil, fmt.Errorf("p2p: network key is not valid hex: %w", err)
	}
	if len(raw) != PSKLength {
		return nil, fmt.Errorf("p2p: network key must be %d bytes (%d hex chars), got %d",
			PSKLength, PSKLength*2, len(raw))
	}
	return raw, nil
}
