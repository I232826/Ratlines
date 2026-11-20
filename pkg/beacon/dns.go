package beacon

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The DNS fallback: where only DNS gets out (captive portals, strict
// firewalls), a lost device asks its resolver for names under a domain
// whose DNS server is a sink of its owner's. The names carry a short
// sealed report:
//
//	<data>.<data>.<data>.<i>-<n>.<message id>.<domain>
//
// The payload is the beacon key, the time, the signature and the sealed
// report; the sink puts the pieces together and relays them.

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

const dnsChunk = 96 // payload bytes per query (three labels)

// DNSPayload is what one report over DNS carries.
func DNSPayload(beaconKey []byte, at int64, sig, sealed []byte) []byte {
	p := append(append([]byte{}, beaconKey...), binary.BigEndian.AppendUint64(nil, uint64(at))...)
	return append(append(p, sig...), sealed...)
}

// ParseDNSPayload splits a payload.
func ParseDNSPayload(p []byte) (beaconKey []byte, at int64, sig, sealed []byte, err error) {
	if len(p) < 32+8+64+1 {
		return nil, 0, nil, nil, errors.New("beacon: short DNS payload")
	}
	return p[:32], int64(binary.BigEndian.Uint64(p[32:40])), p[40:104], p[104:], nil
}

// DNSNames are the queries that carry payload under domain.
func DNSNames(payload []byte, domain string) []string {
	id := make([]byte, 4)
	rand.Read(id)
	n := (len(payload) + dnsChunk - 1) / dnsChunk
	var names []string
	for i := 0; i < n; i++ {
		chunk := payload[i*dnsChunk : min(len(payload), (i+1)*dnsChunk)]
		enc := strings.ToLower(b32.EncodeToString(chunk))
		var labels []string
		for len(enc) > 0 {
			k := min(len(enc), 60)
			labels = append(labels, enc[:k])
			enc = enc[k:]
		}
		names = append(names, strings.Join(labels, ".")+fmt.Sprintf(".%d-%d.%s.%s", i, n, hex.EncodeToString(id), strings.Trim(domain, ".")))
	}
	return names
}

// SendDNS asks for every name: through the system's resolver, or straight
// at server ("host:port") when given.
func SendDNS(ctx context.Context, names []string, server string) {
	r := net.DefaultResolver
	if server != "" {
		r = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "udp", server)
		}}
	}
	for _, n := range names {
		qctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		r.LookupHost(qctx, n)
		cancel()
	}
}

// Assembler puts DNS pieces back together.
type Assembler struct {
	Domain string
	mu     sync.Mutex
	parts  map[string]*partial
}

type partial struct {
	n    int
	got  map[int][]byte
	seen time.Time
}

// Add takes a queried name; it returns a payload once all its pieces came.
func (a *Assembler) Add(name string) []byte {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	suffix := "." + strings.ToLower(strings.Trim(a.Domain, "."))
	if !strings.HasSuffix(name, suffix) {
		return nil
	}
	labels := strings.Split(strings.TrimSuffix(name, suffix), ".")
	if len(labels) < 3 {
		return nil
	}
	id, pos := labels[len(labels)-1], labels[len(labels)-2]
	is, ns, ok := strings.Cut(pos, "-")
	i, err1 := strconv.Atoi(is)
	n, err2 := strconv.Atoi(ns)
	if !ok || err1 != nil || err2 != nil || n < 1 || n > 64 || i < 0 || i >= n {
		return nil
	}
	chunk, err := b32.DecodeString(strings.ToUpper(strings.Join(labels[:len(labels)-2], "")))
	if err != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.parts == nil {
		a.parts = map[string]*partial{}
	}
	for k, p := range a.parts {
		if time.Since(p.seen) > 10*time.Minute {
			delete(a.parts, k)
		}
	}
	p := a.parts[id]
	if p == nil {
		if len(a.parts) > 1000 {
			return nil
		}
		p = &partial{n: n, got: map[int][]byte{}}
		a.parts[id] = p
	}
	if p.n != n {
		return nil
	}
	p.got[i], p.seen = chunk, time.Now()
	if len(p.got) < n {
		return nil
	}
	delete(a.parts, id)
	var out []byte
	for k := 0; k < n; k++ {
		out = append(out, p.got[k]...)
	}
	return out
}

// ServeDNS answers every query on pc with an empty answer and hands the
// queried names to onName.
func ServeDNS(pc net.PacketConn, onName func(string)) error {
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		q := buf[:n]
		if len(q) < 12 {
			continue
		}
		name, end, ok := qname(q, 12)
		if !ok || end+4 > len(q) {
			continue
		}
		onName(name)
		// Same ID and question; response, recursion available, no answers.
		resp := append([]byte{}, q[:end+4]...)
		resp[2] = 0x80 | (q[2] & 0x01) | 0x04 // QR, RD copied, AA
		resp[3] = 0x80                        // RA, NOERROR
		binary.BigEndian.PutUint16(resp[4:], 1)
		binary.BigEndian.PutUint16(resp[6:], 0)
		binary.BigEndian.PutUint16(resp[8:], 0)
		binary.BigEndian.PutUint16(resp[10:], 0)
		pc.WriteTo(resp, addr)
	}
}

func qname(msg []byte, off int) (string, int, bool) {
	var labels []string
	for off < len(msg) {
		l := int(msg[off])
		if l == 0 {
			return strings.Join(labels, "."), off + 1, true
		}
		if l > 63 || off+1+l > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[off+1:off+1+l]))
		off += 1 + l
	}
	return "", 0, false
}
