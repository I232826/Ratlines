package agent

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/mesh"
	"github.com/I232826/Ratlines/pkg/roles"
	"github.com/I232826/Ratlines/pkg/rshell"
	"github.com/I232826/Ratlines/pkg/sandbox"
)

// Containers: small servers people keep on someone else's machine, and
// reach with `rali ssh`. The machine's owner decides on the machine who
// may have them, how many each, and how big; the container is the
// holder's, locked down like a job (its own user namespace, no
// capabilities), with its own writable filesystem kept across stops and
// reboots. Its way out to the internet goes through the holder's own
// device, never the host's.

// ContainerOffer is what a machine's owner offers.
type ContainerOffer struct {
	// For: owner IDs, roles or "*"; empty: only the owner's own devices.
	For []string `json:"for,omitempty"`
	// PerPerson is how many containers one person may keep (default 1).
	PerPerson int `json:"per_person,omitempty"`
	// Each container at most:
	CPUs     float64 `json:"cpus"`
	MemoryMB int     `json:"memory_mb"`
	// Images allowed (prefixes); empty: any.
	Images []string `json:"images,omitempty"`
}

// SetContainers offers (or, nil, withdraws) containers.
func (o *Offers) SetContainers(c *ContainerOffer) error {
	if c != nil {
		if c.CPUs <= 0 || c.MemoryMB < 128 {
			return fmt.Errorf("%w: containers need cpus and at least 128 MB", ErrBadOffer)
		}
		if err := fitsMachine(c.CPUs, c.MemoryMB); err != nil {
			return err
		}
		if c.PerPerson <= 0 {
			c.PerPerson = 1
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.state.Containers = c
	return o.saveAndSync()
}

// ContainersOffer is the offer, if any.
func (o *Offers) ContainersOffer() *ContainerOffer {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.state.Containers == nil {
		return nil
	}
	c := *o.state.Containers
	return &c
}

func (a offersAPI) SetContainers(raw json.RawMessage) error {
	var c *ContainerOffer
	if len(strings.TrimSpace(string(raw))) == 0 || string(raw) == "null" {
		return a.o.SetContainers(nil)
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return fmt.Errorf("%w: %v", ErrBadOffer, err)
	}
	return a.o.SetContainers(c)
}

// containerGrants announce who may keep containers here. Callers hold o.mu.
func (o *Offers) containerGrants() []roles.Grant {
	if o.state.Containers == nil {
		return nil
	}
	self := o.n.Status().Name
	var out []roles.Grant
	if d, ok := o.n.Network().Device(self); ok && d.Owner != "" {
		out = append(out, roles.Grant{ID: "containers-owner", Share: roles.ContainersShare, To: []string{d.Owner}, IssuedBy: self})
	}
	if len(o.state.Containers.For) > 0 {
		out = append(out, roles.Grant{ID: "containers-for", Share: roles.ContainersShare, To: o.state.Containers.For, IssuedBy: self})
	}
	return out
}

// --- the host

// Container is one, as the host keeps it.
type Container struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Host     string    `json:"host"`
	Owner    string    `json:"owner"`
	Image    string    `json:"image"`
	CPUs     float64   `json:"cpus"`
	MemoryMB int       `json:"memory_mb"`
	Created  time.Time `json:"created"`
	Running  bool      `json:"running"`
	// Internet: its ways out, through the holder's network: one per exit
	// in their order (each's Name is the device it goes through); Via is
	// the one in use.
	Internet bool      `json:"internet"`
	Exits    []JobExit `json:"exits,omitempty"`
	Via      string    `json:"via,omitempty"`
}

// ContainerRequest asks for one.
type ContainerRequest struct {
	Name  string    `json:"name"`
	Image string    `json:"image"`
	Exits []JobExit `json:"exits,omitempty"`
}

var containerNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

type containerStore struct {
	path string
	mu   sync.Mutex
	m    map[string]*Container
	nets map[string]func()
	ns   map[string]string // container → its network namespace
}

func (h *JobHost) cstore() *containerStore {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ctrs == nil {
		h.ctrs = &containerStore{path: filepath.Join(h.StateDir, "containers.json"), m: map[string]*Container{}, nets: map[string]func(){}, ns: map[string]string{}}
		if raw, err := os.ReadFile(h.ctrs.path); err == nil {
			json.Unmarshal(raw, &h.ctrs.m)
		}
	}
	return h.ctrs
}

func (cs *containerStore) save() {
	raw, _ := json.MarshalIndent(cs.m, "", "  ")
	os.WriteFile(cs.path, raw, 0o600)
}

func (h *JobHost) spec(c *Container) (sandbox.Spec, error) {
	sum := sha256.Sum256([]byte(c.Owner))
	data, err := h.Runner.DataDir(hex.EncodeToString(sum[:8]))
	if err != nil {
		return sandbox.Spec{}, err
	}
	return sandbox.Spec{ID: c.ID, Image: c.Image, Cmd: []string{"sleep", "infinity"}, CPUs: c.CPUs, MemoryMB: c.MemoryMB,
		DataDir: data, Persistent: true, Hostname: c.Name, Labels: map[string]string{"owner": hex.EncodeToString(sum[:8]), "container": c.Name}}, nil
}

// online reports whether a way out's device answers this machine now:
// a tunnel to it, and its siblings' port answering within two seconds
// (WireGuard alone notices a device gone only minutes later).
func (h *JobHost) online(je JobExit) bool {
	st := h.N.Status()
	if je.Peer == st.PublicKey {
		return true // this machine itself
	}
	up := false
	for _, p := range st.Peers {
		if p.PublicKey == je.Peer {
			up = p.Online
		}
	}
	if !up {
		return false
	}
	ap, err := netip.ParseAddrPort(je.Endpoint)
	if err != nil {
		return up
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(ap.Addr().String(), strconv.Itoa(SiblingPort)), 2*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// best is the first of c's ways out that's online (the first, if none is).
func (h *JobHost) best(c *Container) int {
	for i, je := range c.Exits {
		if h.online(je) {
			return i
		}
	}
	return 0
}

func (h *JobHost) attach(ns string, c *Container, i int) error {
	je := c.Exits[i]
	jn, err := JobNetFrom(je)
	if err != nil {
		return err
	}
	jn.Name = "rlc-" + c.ID[1:9]
	return jn.Attach(ns)
}

// withNet gives spec its way out first: the best of the holder's.
func (h *JobHost) withNet(ctx context.Context, c *Container, spec *sandbox.Spec) (func(), error) {
	if len(c.Exits) == 0 {
		return nil, nil
	}
	ns, rel, err := h.Runner.NetNS(ctx)
	if err != nil {
		return nil, err
	}
	i := h.best(c)
	if err := h.attach(ns, c, i); err != nil {
		rel()
		return nil, fmt.Errorf("the container's way out: %v", err)
	}
	c.Via = c.Exits[i].Name
	spec.NetNS, spec.DNS = ns, c.Exits[i].DNS
	h.cstore().setNS(c.ID, ns)
	return rel, nil
}

func (cs *containerStore) setNS(id, ns string) {
	cs.mu.Lock()
	cs.ns[id] = ns
	cs.mu.Unlock()
}

// watchContainers moves containers to a better way out: when the one in
// use goes, the next of the holder's that's online; when an earlier one
// comes back, to it.
func (h *JobHost) watchContainers(ctx context.Context) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cs := h.cstore()
		cs.mu.Lock()
		var todo []*Container
		for id, c := range cs.m {
			if len(c.Exits) > 1 && cs.ns[id] != "" {
				todo = append(todo, c)
			}
		}
		cs.mu.Unlock()
		for _, c := range todo {
			i := h.best(c)
			if c.Exits[i].Name == c.Via || !h.online(c.Exits[i]) {
				continue
			}
			cs.mu.Lock()
			ns := cs.ns[c.ID]
			cs.mu.Unlock()
			name := "rlc-" + c.ID[1:9]
			mesh.DetachJob(ns, name)
			if err := h.attach(ns, c, i); err != nil {
				h.Logger.Warn("container's way out", "container", c.Name, "err", err)
				continue
			}
			h.Logger.Info("container's way out moved", "container", c.Name, "from", c.Via, "to", c.Exits[i].Name)
			cs.mu.Lock()
			c.Via = c.Exits[i].Name
			cs.save()
			cs.mu.Unlock()
		}
	}
}

func (h *JobHost) createContainer(ctx context.Context, m roles.Member, owner string, req ContainerRequest) (*Container, int, error) {
	offer := h.Offers.ContainersOffer()
	if offer == nil {
		return nil, http.StatusNotFound, errors.New("this machine offers no containers")
	}
	if !h.Offers.GrantedFor(roles.ContainersShare, m) {
		return nil, http.StatusForbidden, errors.New("this machine's owner hasn't let you keep containers here")
	}
	if !containerNameRE.MatchString(req.Name) {
		return nil, http.StatusBadRequest, errors.New("a name like web or my-box (lowercase letters, digits, dashes)")
	}
	if req.Image == "" {
		req.Image = "docker.io/library/debian:stable"
	}
	if !imageAllowed(req.Image, offer.Images) {
		return nil, http.StatusForbidden, fmt.Errorf("image not allowed here (allowed: %s)", strings.Join(offer.Images, ", "))
	}
	cs := h.cstore()
	cs.mu.Lock()
	n := 0
	for _, c := range cs.m {
		if c.Owner == owner {
			n++
			if c.Name == req.Name {
				cs.mu.Unlock()
				return nil, http.StatusConflict, fmt.Errorf("you have a container called %s here already", req.Name)
			}
		}
	}
	cs.mu.Unlock()
	if n >= offer.PerPerson && !h.isHostOwner(owner) {
		return nil, http.StatusForbidden, fmt.Errorf("you keep %d here already, as many as its owner lets one person", n)
	}
	b := make([]byte, 5)
	rand.Read(b)
	c := &Container{ID: "c" + hex.EncodeToString(b), Name: req.Name, Host: h.N.Status().Name, Owner: owner, Image: req.Image,
		CPUs: offer.CPUs, MemoryMB: offer.MemoryMB, Created: time.Now().UTC(), Exits: req.Exits, Internet: len(req.Exits) > 0}
	spec, err := h.spec(c)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if err := spec.Validate(); err != nil {
		return nil, http.StatusBadRequest, err
	}
	rel, err := h.withNet(ctx, c, &spec)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	if _, err := h.Runner.Start(ctx, spec); err != nil {
		if rel != nil {
			rel()
		}
		return nil, http.StatusInternalServerError, fmt.Errorf("the container didn't start: %v", err)
	}
	c.Running = true
	cs.mu.Lock()
	cs.m[c.ID] = c
	if rel != nil {
		cs.nets[c.ID] = rel
	}
	cs.save()
	cs.mu.Unlock()
	h.Logger.Info("container made", "container", c.Name, "id", c.ID, "for", owner)
	return c, http.StatusOK, nil
}

func (h *JobHost) isHostOwner(owner string) bool {
	d, ok := h.N.Network().Device(h.N.Status().Name)
	return ok && d.Owner != "" && d.Owner == owner
}

// ensureRunning starts a stopped container (after a reboot, with its way
// out made anew).
func (h *JobHost) ensureRunning(ctx context.Context, c *Container) error {
	if h.Runner.IsRunning(ctx, c.ID) {
		return nil
	}
	spec, err := h.spec(c)
	if err != nil {
		return err
	}
	rel, err := h.withNet(ctx, c, &spec)
	if err != nil {
		return err
	}
	if _, err := h.Runner.Revive(ctx, spec); err != nil {
		if rel != nil {
			rel()
		}
		return err
	}
	cs := h.cstore()
	cs.mu.Lock()
	if old := cs.nets[c.ID]; old != nil {
		old()
	}
	if rel != nil {
		cs.nets[c.ID] = rel
	}
	cs.mu.Unlock()
	return nil
}

// containers handles /v1/containers on the job port.
func (h *JobHost) containers(w http.ResponseWriter, r *http.Request, m roles.Member, owner string) {
	cs := h.cstore()
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/containers"), "/")
	id, action, _ := strings.Cut(rest, "/")
	if rest == "" {
		switch r.Method {
		case http.MethodGet:
			cs.mu.Lock()
			out := []Container{}
			for _, c := range cs.m {
				if c.Owner == owner {
					cc := *c
					cc.Exits = nil
					out = append(out, cc)
				}
			}
			cs.mu.Unlock()
			for i := range out {
				out[i].Running = h.Runner.IsRunning(r.Context(), out[i].ID)
			}
			sort.Slice(out, func(i, k int) bool { return out[i].Name < out[k].Name })
			writeJSON(w, out)
		case http.MethodPost:
			var req ContainerRequest
			if json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req) != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			c, status, err := h.createContainer(r.Context(), m, owner, req)
			if err != nil {
				http.Error(w, err.Error(), status)
				return
			}
			cc := *c
			cc.Exits = nil
			writeJSON(w, cc)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
		return
	}
	cs.mu.Lock()
	c := cs.m[id]
	cs.mu.Unlock()
	if c == nil || c.Owner != owner {
		http.Error(w, "no such container", http.StatusNotFound)
		return
	}
	switch {
	case action == "start" && r.Method == http.MethodPost:
		if err := h.ensureRunning(r.Context(), c); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case action == "stop" && r.Method == http.MethodPost:
		h.Runner.Halt(r.Context(), c.ID)
		w.WriteHeader(http.StatusNoContent)
	case action == "" && r.Method == http.MethodDelete:
		h.Runner.Remove(r.Context(), c.ID)
		cs.mu.Lock()
		if rel := cs.nets[c.ID]; rel != nil {
			rel()
		}
		delete(cs.nets, c.ID)
		delete(cs.ns, c.ID)
		delete(cs.m, c.ID)
		cs.save()
		cs.mu.Unlock()
		h.Logger.Info("container removed", "container", c.Name, "id", c.ID)
		w.WriteHeader(http.StatusNoContent)
	case action == "shell" && r.Method == http.MethodGet:
		if err := h.ensureRunning(r.Context(), c); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "can't take over the connection", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: rshell\r\nConnection: Upgrade\r\n\r\n")
		brw.Flush()
		cmd, err := h.Runner.Shell(context.Background(), c.ID)
		if err != nil {
			return
		}
		h.Logger.Info("shell", "container", c.Name, "for", owner)
		rshell.Serve(struct {
			io.Reader
			io.Writer
		}{brw.Reader, conn}, cmd)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// --- the holder's device

// containerHosts are the machines that let this device's owner keep
// containers.
func (c *JobClient) containerHosts() []string {
	nw := c.N.Network()
	me, ok := nw.Device(c.N.Status().Name)
	if !ok {
		return nil
	}
	now := time.Now()
	var out []string
	for _, g := range nw.Policy.Grants {
		if g.Share == roles.ContainersShare && g.Valid(me.Member(), now) && !slices.Contains(out, g.IssuedBy) {
			out = append(out, g.IssuedBy)
		}
	}
	sort.Strings(out)
	return out
}

func (c *JobClient) ccall(ctx context.Context, method, host, path string, in, out any) error {
	base, err := c.hostURL(host)
	if err != nil {
		return err
	}
	var body []byte
	if in != nil {
		body, _ = json.Marshal(in)
	}
	resp, err := c.Src.PeerRequest(ctx, method, base+"/v1/containers"+path, body)
	if err != nil {
		return reachErr(host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%s: %s", host, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// Containers lists this owner's containers on every machine that lets
// them keep some (and which machines those are).
func (c *JobClient) Containers(ctx context.Context) any {
	hosts := c.containerHosts()
	out := []Container{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			var some []Container
			if c.ccall(cctx, http.MethodGet, h, "", nil, &some) == nil {
				mu.Lock()
				out = append(out, some...)
				mu.Unlock()
			}
		}(h)
	}
	wg.Wait()
	sort.Slice(out, func(i, k int) bool { return out[i].Host+out[i].Name < out[k].Host+out[k].Name })
	if hosts == nil {
		hosts = []string{}
	}
	return map[string]any{"containers": out, "hosts": hosts}
}

// NewContainer makes one on host; with internet, its way out is this
// device (for now).
func (c *JobClient) NewContainer(ctx context.Context, host, name, image string, internet bool) (any, error) {
	req := ContainerRequest{Name: name, Image: image}
	var via []string
	if internet {
		if c.Ways == nil {
			return nil, errors.New("this device can't arrange a way out")
		}
		exits, err := c.Ways.For(ctx, wayName(host, name), host)
		if err != nil {
			return nil, fmt.Errorf("no way out for it: %w", err)
		}
		req.Exits = exits
		for _, e := range exits {
			via = append(via, e.Name)
		}
		time.Sleep(2 * time.Second) // the exits' gateways admit the new handouts
	}
	var out Container
	if err := c.ccall(ctx, http.MethodPost, host, "", req, &out); err != nil {
		if len(via) > 0 {
			c.Ways.Release(context.Background(), wayName(host, name), via)
		}
		return nil, err
	}
	return out, nil
}

// wayName names a container's ways out, the same on every exit.
func wayName(host, name string) string {
	s := strings.ToLower(host + "-" + name)
	s = regexp.MustCompile(`[^a-z0-9-]`).ReplaceAllString(s, "-")
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

// ContainerAct starts, stops or (action "remove") removes one.
func (c *JobClient) ContainerAct(ctx context.Context, host, id, action string) error {
	switch action {
	case "start", "stop":
		return c.ccall(ctx, http.MethodPost, host, "/"+id+"/"+action, nil, nil)
	case "remove":
		var list []Container
		c.ccall(ctx, http.MethodGet, host, "", nil, &list)
		if err := c.ccall(ctx, http.MethodDelete, host, "/"+id, nil, nil); err != nil {
			return err
		}
		for _, x := range list {
			if x.ID == id && c.Ways != nil {
				exits := c.Ways.Settings.Get().Exits
				if len(exits) == 0 {
					exits = []string{c.N.Status().Name}
				}
				c.Ways.Release(ctx, wayName(host, x.Name), exits)
			}
		}
		return nil
	}
	return errors.New("start, stop or remove")
}

// Shell opens a shell in a container: the connection carries rshell frames.
func (c *JobClient) Shell(ctx context.Context, host, id string) (net.Conn, error) {
	base, err := c.hostURL(host)
	if err != nil {
		return nil, err
	}
	addr := strings.TrimPrefix(base, "http://")
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/containers/"+id+"/shell", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "rshell")
	if err := c.Src.SignPeer(req, nil); err != nil {
		conn.Close()
		return nil, err
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		conn.Close()
		return nil, fmt.Errorf("%s: %s", host, strings.TrimSpace(string(msg)))
	}
	return &bufConn{Conn: conn, r: br}, nil
}

// ContainersAPI adapts the client to the agent API.
func (c *JobClient) ContainersAPI() containersAPI { return containersAPI{c} }

type containersAPI struct{ c *JobClient }

func (a containersAPI) List(ctx context.Context) any { return a.c.Containers(ctx) }
func (a containersAPI) New(ctx context.Context, host, name, image string, internet bool) (any, error) {
	return a.c.NewContainer(ctx, host, name, image, internet)
}
func (a containersAPI) Act(ctx context.Context, host, id, action string) error {
	return a.c.ContainerAct(ctx, host, id, action)
}
func (a containersAPI) Shell(ctx context.Context, host, id string) (net.Conn, error) {
	return a.c.Shell(ctx, host, id)
}
