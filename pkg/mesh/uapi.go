package mesh

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// WireGuard's cross-platform configuration protocol ("UAPI"), spoken
// directly to an in-process wireguard-go device. Used where wgctrl can't
// reach the device through a socket (Android).

// uapiSet renders cfg as a UAPI "set" operation.
func uapiSet(cfg wgtypes.Config) string {
	var b strings.Builder
	key := func(k wgtypes.Key) string { return hex.EncodeToString(k[:]) }
	if cfg.PrivateKey != nil {
		fmt.Fprintf(&b, "private_key=%s\n", key(*cfg.PrivateKey))
	}
	if cfg.ListenPort != nil {
		fmt.Fprintf(&b, "listen_port=%d\n", *cfg.ListenPort)
	}
	if cfg.FirewallMark != nil {
		fmt.Fprintf(&b, "fwmark=%d\n", *cfg.FirewallMark)
	}
	if cfg.ReplacePeers {
		b.WriteString("replace_peers=true\n")
	}
	for _, p := range cfg.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", key(p.PublicKey))
		if p.Remove {
			b.WriteString("remove=true\n")
			continue
		}
		if p.UpdateOnly {
			b.WriteString("update_only=true\n")
		}
		if p.PresharedKey != nil {
			fmt.Fprintf(&b, "preshared_key=%s\n", key(*p.PresharedKey))
		}
		if p.Endpoint != nil {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint.String())
		}
		if p.PersistentKeepaliveInterval != nil {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", int(p.PersistentKeepaliveInterval.Seconds()))
		}
		if p.ReplaceAllowedIPs {
			b.WriteString("replace_allowed_ips=true\n")
		}
		for _, ip := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", ip.String())
		}
	}
	return b.String()
}

// uapiPeers parses a UAPI "get" response into its peers.
func uapiPeers(get string) ([]wgtypes.Peer, error) {
	var peers []wgtypes.Peer
	var cur *wgtypes.Peer
	var sec, nsec int64
	flush := func() {
		if cur != nil {
			if sec != 0 || nsec != 0 {
				cur.LastHandshakeTime = time.Unix(sec, nsec)
			}
			peers = append(peers, *cur)
		}
		sec, nsec = 0, 0
	}
	sc := bufio.NewScanner(strings.NewReader(get))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		if k == "public_key" {
			flush()
			raw, err := hex.DecodeString(v)
			if err != nil || len(raw) != wgtypes.KeyLen {
				return nil, fmt.Errorf("mesh: bad public key in device state")
			}
			cur = &wgtypes.Peer{}
			copy(cur.PublicKey[:], raw)
			continue
		}
		if cur == nil {
			continue // device-level field
		}
		switch k {
		case "endpoint":
			if ap, err := netip.ParseAddrPort(v); err == nil {
				cur.Endpoint = net.UDPAddrFromAddrPort(ap)
			}
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			cur.ReceiveBytes, _ = strconv.ParseInt(v, 10, 64)
		case "tx_bytes":
			cur.TransmitBytes, _ = strconv.ParseInt(v, 10, 64)
		case "persistent_keepalive_interval":
			n, _ := strconv.Atoi(v)
			cur.PersistentKeepaliveInterval = time.Duration(n) * time.Second
		case "allowed_ip":
			if _, ipn, err := net.ParseCIDR(v); err == nil {
				cur.AllowedIPs = append(cur.AllowedIPs, *ipn)
			}
		case "protocol_version":
			cur.ProtocolVersion, _ = strconv.Atoi(v)
		}
	}
	flush()
	return peers, sc.Err()
}

// uapiListenPort is the port in a UAPI "get" answer (0: none bound).
func uapiListenPort(get string) int {
	for _, line := range strings.Split(get, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			return n
		}
	}
	return 0
}
