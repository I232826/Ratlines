package onion

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"os"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/blindsig"
	"github.com/I232826/Ratlines/pkg/cert"
)

// Anonymous tokens for hidden services (SHARING.md 8b): a client fetches
// tokens through the service, showing who it is; the service signs them
// blind. Each later connection — on a fresh circuit — spends one: the
// service checks "allowed and paid" without learning who it is.

type tokenMsg struct {
	Op      string            `json:"op"` // key, issue, use
	Cert    *cert.Certificate `json:"cert,omitempty"`
	At      int64             `json:"at,omitempty"`
	Sig     []byte            `json:"sig,omitempty"`
	Blinded [][]byte          `json:"blinded,omitempty"`
	Token   []byte            `json:"token,omitempty"`
	TSig    []byte            `json:"tsig,omitempty"`
}

type tokenReply struct {
	OK    bool     `json:"ok"`
	Error string   `json:"error,omitempty"`
	N     []byte   `json:"n,omitempty"`
	E     int      `json:"e,omitempty"`
	Sigs  [][]byte `json:"sigs,omitempty"`
}

func writeMsg(w io.Writer, v any) error {
	raw, _ := json.Marshal(v)
	_, err := w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(raw))), raw...))
	return err
}

func readMsg(r io.Reader, v any) error {
	h := make([]byte, 4)
	if _, err := io.ReadFull(r, h); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(h)
	if n > 256<<10 {
		return errors.New("onion: message too large")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// IssueMessage is what a client signs to ask for tokens.
func IssueMessage(service string, at int64, blinded [][]byte) []byte {
	h := sha256.New()
	for _, b := range blinded {
		h.Write(b)
	}
	m := append([]byte("ratlines-onion-tokens\x00"+service+"\x00"), h.Sum(nil)...)
	return binary.BigEndian.AppendUint64(m, uint64(at))
}

// Guard admits a hidden service's clients by token.
type Guard struct {
	Key     *rsa.PrivateKey
	Service string
	// Allow decides who may get tokens: the client's certificate, already
	// checked to have signed the request.
	Allow func(c cert.Certificate) error
	// SpentFile keeps spent tokens across restarts ("" : memory only).
	SpentFile string

	mu    sync.Mutex
	spent map[string]bool
}

// Handle wraps next: only clients spending a valid token reach it.
func (g *Guard) Handle(next func(io.ReadWriteCloser)) func(io.ReadWriteCloser) {
	return func(c io.ReadWriteCloser) {
		var m tokenMsg
		if readMsg(c, &m) != nil {
			c.Close()
			return
		}
		switch m.Op {
		case "key":
			writeMsg(c, tokenReply{OK: true, N: g.Key.N.Bytes(), E: g.Key.E})
			// The issue request may follow on the same connection.
			if readMsg(c, &m) != nil || m.Op != "issue" {
				c.Close()
				return
			}
			fallthrough
		case "issue":
			sigs, err := g.issue(m)
			if err != nil {
				writeMsg(c, tokenReply{Error: err.Error()})
			} else {
				writeMsg(c, tokenReply{OK: true, Sigs: sigs})
			}
			c.Close()
		case "use":
			if err := g.spend(m.Token, m.TSig); err != nil {
				writeMsg(c, tokenReply{Error: err.Error()})
				c.Close()
				return
			}
			writeMsg(c, tokenReply{OK: true})
			next(c)
		default:
			c.Close()
		}
	}
}

func (g *Guard) issue(m tokenMsg) ([][]byte, error) {
	if m.Cert == nil || len(m.Blinded) == 0 || len(m.Blinded) > 20 || time.Since(time.Unix(m.At, 0)).Abs() > 5*time.Minute {
		return nil, errors.New("bad token request")
	}
	k, err := cert.ParsePublicKey(m.Cert.SigningKey)
	if err != nil || !ed25519.Verify(k, IssueMessage(g.Service, m.At, m.Blinded), m.Sig) {
		return nil, errors.New("the request isn't signed by that device")
	}
	if err := g.Allow(*m.Cert); err != nil {
		return nil, err
	}
	var out [][]byte
	for _, b := range m.Blinded {
		s, err := blindsig.Sign(g.Key, b)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func (g *Guard) spend(token, sig []byte) error {
	if len(token) != 32 || !blindsig.Verify(&g.Key.PublicKey, token, sig) {
		return errors.New("not a token of this service")
	}
	id := hex.EncodeToString(token)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.spent == nil {
		g.spent = map[string]bool{}
		if raw, err := os.ReadFile(g.SpentFile); err == nil && g.SpentFile != "" {
			for i := 0; i+64 <= len(raw); i += 65 {
				g.spent[string(raw[i:i+64])] = true
			}
		}
	}
	if g.spent[id] {
		return errors.New("that token was used already")
	}
	g.spent[id] = true
	if g.SpentFile != "" {
		if f, err := os.OpenFile(g.SpentFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			f.Write([]byte(id + "\n"))
			f.Close()
		}
	}
	return nil
}

// Wallet holds a client's tokens for one service.
type Wallet struct {
	Service string
	Cert    cert.Certificate
	Sign    func([]byte) []byte // the device's signing key
	Path    string              // where unspent tokens are kept ("": memory)

	mu     sync.Mutex
	tokens [][2][]byte // token, signature
}

func (w *Wallet) load() {
	if w.tokens != nil || w.Path == "" {
		return
	}
	if raw, err := os.ReadFile(w.Path); err == nil {
		json.Unmarshal(raw, &w.tokens)
	}
}

func (w *Wallet) save() {
	if w.Path != "" {
		raw, _ := json.Marshal(w.tokens)
		os.WriteFile(w.Path, raw, 0o600)
	}
}

// Fill fetches n tokens over c (a fresh connection to the service).
func (w *Wallet) Fill(c io.ReadWriter, n int) error {
	if err := writeMsg(c, tokenMsg{Op: "key"}); err != nil {
		return err
	}
	var kr tokenReply
	if err := readMsg(c, &kr); err != nil || !kr.OK {
		return errors.New("onion: the service sent no token key")
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(kr.N), E: kr.E}
	var msgs, blinded [][]byte
	var rs []*big.Int
	for i := 0; i < n; i++ {
		t := make([]byte, 32)
		rand.Read(t)
		b, r, err := blindsig.Blind(pub, t)
		if err != nil {
			return err
		}
		msgs, blinded, rs = append(msgs, t), append(blinded, b), append(rs, r)
	}
	at := time.Now().Unix()
	if err := writeMsg(c, tokenMsg{Op: "issue", Cert: &w.Cert, At: at, Sig: w.Sign(IssueMessage(w.Service, at, blinded)), Blinded: blinded}); err != nil {
		return err
	}
	var ir tokenReply
	if err := readMsg(c, &ir); err != nil {
		return err
	}
	if !ir.OK || len(ir.Sigs) != n {
		return errors.New("onion: no tokens: " + ir.Error)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.load()
	for i := range msgs {
		sig := blindsig.Unblind(pub, ir.Sigs[i], rs[i])
		if blindsig.Verify(pub, msgs[i], sig) {
			w.tokens = append(w.tokens, [2][]byte{msgs[i], sig})
		}
	}
	w.save()
	return nil
}

// Count is how many tokens are left.
func (w *Wallet) Count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.load()
	return len(w.tokens)
}

// Use spends a token on c (a fresh connection to the service).
func (w *Wallet) Use(c io.ReadWriter) error {
	w.mu.Lock()
	w.load()
	if len(w.tokens) == 0 {
		w.mu.Unlock()
		return errors.New("onion: no tokens left")
	}
	t := w.tokens[0]
	w.tokens = w.tokens[1:]
	w.save()
	w.mu.Unlock()
	if err := writeMsg(c, tokenMsg{Op: "use", Token: t[0], TSig: t[1]}); err != nil {
		return err
	}
	var r tokenReply
	if err := readMsg(c, &r); err != nil || !r.OK {
		return errors.New("onion: the service refused the token: " + r.Error)
	}
	return nil
}
