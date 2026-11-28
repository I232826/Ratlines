package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/beacon"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
)

// BeaconSink takes lost devices' reports at addresses the owner chose
// (HTTP, or the DNS fallback) and relays them to the coordinator, signed
// as this device, so the owner sees every report in one place.
type BeaconSink struct {
	Src    *coord.HTTPSource
	Logger *slog.Logger
}

func (b *BeaconSink) relay(key string, at int64, sealed, sig []byte, from string) {
	pub, err := cert.ParsePublicKey(key)
	if err != nil || !ed25519.Verify(pub, beacon.SignedMessage(at, sealed), sig) {
		return // not a beacon's report
	}
	body, _ := json.Marshal(map[string]any{"at": at, "sealed": sealed, "sig": sig, "from": from})
	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		resp, err := b.Src.Request(ctx, http.MethodPost, "/v1/beacon/"+key, body)
		cancel()
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				b.Logger.Info("relayed a lost device's report", "from", from, "status", resp.StatusCode)
				return
			}
		}
		time.Sleep(time.Duration(i+1) * 10 * time.Second)
	}
}

// ServeHTTP takes POST /v1/beacon/{key} like the coordinator does.
func (b *BeaconSink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key, ok := strings.CutPrefix(r.URL.Path, "/v1/beacon/")
	if !ok || r.Method != http.MethodPost {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	var req struct {
		At     int64  `json:"at"`
		Sealed []byte `json:"sealed"`
		Sig    []byte `json:"sig"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	from, _, _ := net.SplitHostPort(r.RemoteAddr)
	go b.relay(key, req.At, req.Sealed, req.Sig, from)
	w.WriteHeader(http.StatusAccepted)
}

// ServeDNS is the fallback: a DNS server for domain whose queries carry
// reports.
func (b *BeaconSink) ServeDNS(ctx context.Context, addr, domain string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); pc.Close() }()
	a := &beacon.Assembler{Domain: domain}
	return beacon.ServeDNS(pc, func(name string) {
		p := a.Add(name)
		if p == nil {
			return
		}
		key, at, sig, sealed, err := beacon.ParseDNSPayload(p)
		if err == nil {
			go b.relay(hex.EncodeToString(key), at, sealed, sig, "dns")
		}
	})
}
