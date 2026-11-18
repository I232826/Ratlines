// Package aiproxy shares a GPU's AI endpoint (Ollama, llama.cpp, vLLM:
// anything over HTTP) fairly (SHARING.md: GPU/AI endpoint sharing). It
// sits between the netshare and the endpoint:
//
//   - at most Concurrent requests reach the GPU at once;
//   - waiting requests are served round-robin by user, so one person's
//     batch job can't starve everyone else;
//   - each user has a daily request cap;
//   - responses stream through (tokens as they come).
//
// Users are told apart by their mesh address: the gateway delivers share
// traffic to a target on this machine without rewriting the source.
package aiproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sync"
	"time"
)

// Config is the owner's settings (a JSON file).
type Config struct {
	// Listen is where the share points, e.g. "192.168.1.50:11435".
	Listen string `json:"listen"`
	// Upstream is the endpoint, e.g. "http://127.0.0.1:11434".
	Upstream string `json:"upstream"`
	// Concurrent requests on the GPU (default 1).
	Concurrent int `json:"concurrent,omitempty"`
	// RequestsPerDay per user (0: no cap).
	RequestsPerDay int `json:"requests_per_day,omitempty"`
	// MaxQueue per user (default 8): more waiting is refused.
	MaxQueue int `json:"max_queue,omitempty"`
}

// LoadConfig reads a config file.
func LoadConfig(path string) (Config, error) {
	var c Config
	raw, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("aiproxy: %s: %w", path, err)
	}
	if c.Listen == "" || c.Upstream == "" {
		return c, fmt.Errorf("aiproxy: listen and upstream are required")
	}
	return c, nil
}

// Proxy is the fair front of one endpoint.
type Proxy struct {
	cfg Config
	rp  *httputil.ReverseProxy
	// Now is the clock (tests).
	Now func() time.Time

	mu      sync.Mutex
	running int
	queues  map[string][]chan struct{} // user → waiting requests
	order   []string                   // users, in turn order
	next    int
	day     string
	counts  map[string]int
	served  map[string]int // since start, for Stats
}

// New makes a proxy for cfg.
func New(cfg Config) (*Proxy, error) {
	u, err := url.Parse(cfg.Upstream)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("aiproxy: upstream %q", cfg.Upstream)
	}
	if cfg.Concurrent <= 0 {
		cfg.Concurrent = 1
	}
	if cfg.MaxQueue <= 0 {
		cfg.MaxQueue = 8
	}
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.FlushInterval = -1 // stream tokens as they come
	return &Proxy{cfg: cfg, rp: rp, Now: time.Now, queues: map[string][]chan struct{}{}, counts: map[string]int{}, served: map[string]int{}}, nil
}

func user(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ServeHTTP queues the request for its user's turn.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u := user(r)
	turn, err := p.enqueue(u)
	if err != nil {
		http.Error(w, err.Error(), http.StatusTooManyRequests)
		return
	}
	select {
	case <-turn:
	case <-r.Context().Done():
		p.cancel(u, turn)
		return
	}
	defer p.done()
	p.rp.ServeHTTP(w, r)
}

func (p *Proxy) enqueue(u string) (chan struct{}, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if day := p.Now().UTC().Format("2006-01-02"); day != p.day {
		p.day, p.counts = day, map[string]int{}
	}
	if p.cfg.RequestsPerDay > 0 && p.counts[u] >= p.cfg.RequestsPerDay {
		return nil, fmt.Errorf("daily limit of %d requests reached", p.cfg.RequestsPerDay)
	}
	if len(p.queues[u]) >= p.cfg.MaxQueue {
		return nil, fmt.Errorf("you have %d requests waiting already", len(p.queues[u]))
	}
	p.counts[u]++
	ch := make(chan struct{})
	if _, known := p.queues[u]; !known {
		p.order = append(p.order, u)
	}
	p.queues[u] = append(p.queues[u], ch)
	p.dispatch()
	return ch, nil
}

// dispatch starts waiting requests while there are free slots, taking
// users in turn. Callers hold p.mu.
func (p *Proxy) dispatch() {
	for p.running < p.cfg.Concurrent {
		started := false
		for i := 0; i < len(p.order); i++ {
			idx := (p.next + i) % len(p.order)
			u := p.order[idx]
			if q := p.queues[u]; len(q) > 0 {
				p.queues[u] = q[1:]
				p.running++
				p.served[u]++
				close(q[0])
				p.next = idx + 1
				started = true
				break
			}
		}
		if !started {
			return
		}
	}
}

func (p *Proxy) done() {
	p.mu.Lock()
	p.running--
	p.dispatch()
	p.mu.Unlock()
}

func (p *Proxy) cancel(u string, ch chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	q := p.queues[u]
	for i, c := range q {
		if c == ch {
			p.queues[u] = append(q[:i:i], q[i+1:]...)
			return
		}
	}
	// It got its turn just as it gave up: free the slot.
	p.running--
	p.dispatch()
}

// Stats is what the proxy has done.
type Stats struct {
	Running int            `json:"running"`
	Waiting map[string]int `json:"waiting"`
	Today   map[string]int `json:"today"`
}

// Stats reports the queue.
func (p *Proxy) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := Stats{Running: p.running, Waiting: map[string]int{}, Today: map[string]int{}}
	for u, q := range p.queues {
		if len(q) > 0 {
			st.Waiting[u] = len(q)
		}
	}
	for u, n := range p.counts {
		st.Today[u] = n
	}
	return st
}

// Run serves until ctx ends.
func (p *Proxy) Run(ctx context.Context) error {
	srv := &http.Server{Addr: p.cfg.Listen, Handler: p, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	err := srv.ListenAndServe()
	if ctx.Err() != nil {
		return nil
	}
	return err
}
