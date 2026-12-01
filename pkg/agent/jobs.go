package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/roles"
	"github.com/I232826/Ratlines/pkg/sandbox"
)

// JobPort is where a host takes jobs, on its mesh address.
const JobPort = 7171

// Runner starts and stops sandboxes (sandbox.Runner).
type Runner interface {
	Start(ctx context.Context, s sandbox.Spec) (int, error)
	Stop(ctx context.Context, id string) error
	Logs(ctx context.Context, id string, tail int) (string, error)
	Running(ctx context.Context) ([]string, error)
	NetNS(ctx context.Context) (string, func(), error)
	DataDir(guest string) (string, error)
	// Containers people keep (sandbox.Spec.Persistent).
	Shell(ctx context.Context, id string) (*exec.Cmd, error)
	IsRunning(ctx context.Context, id string) bool
	Halt(ctx context.Context, id string) error
	Revive(ctx context.Context, s sandbox.Spec) (int, error)
	Remove(ctx context.Context, id string) error
}

// JobRequest is what a guest's device sends a host.
type JobRequest struct {
	Image    string            `json:"image"`
	Cmd      []string          `json:"cmd,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
	CPUs     float64           `json:"cpus,omitempty"`
	MemoryMB int               `json:"memory_mb,omitempty"`
	Minutes  int               `json:"minutes,omitempty"`
	GPU      bool              `json:"gpu,omitempty"`
	// Exit is the job's way out, through the guest's own device; nil: the
	// job has no network at all.
	Exit *JobExit `json:"exit,omitempty"`
}

// Job is a job as its owner sees it.
type Job struct {
	ID      string    `json:"id"`
	Host    string    `json:"host"`
	Image   string    `json:"image"`
	Owner   string    `json:"owner"`
	Started time.Time `json:"started"`
	Until   time.Time `json:"until"`
	Running bool      `json:"running"`
	Network bool      `json:"network"`
	Exit    string    `json:"exit,omitempty"` // the guest's job exit's name
}

// --- the host

// JobHost runs granted guests' jobs on this machine (COMPUTE.md).
type JobHost struct {
	N       *node.Node
	Offers  *Offers
	Runner  Runner
	Anchors cert.TrustAnchors
	Logger  *slog.Logger
	// StateDir keeps containers.json.
	StateDir string
	// Spaces: players' spaces on this gaming machine (play-space/).
	Spaces *PlaySpaces

	replays coord.ReplayCache
	ctrs    *containerStore
	mu      sync.Mutex
	jobs    map[string]*Job
	nets    map[string]func() // job → release of its network namespace
	plays   playSessions
}

// Serve takes jobs on the mesh address until ctx ends.
func (h *JobHost) Serve(ctx context.Context) {
	h.jobs, h.nets = map[string]*Job{}, map[string]func(){}
	go h.watchContainers(ctx)
	var ip string
	for ctx.Err() == nil {
		if ip = h.N.Status().MeshIP; ip != "" {
			break
		}
		time.Sleep(time.Second)
	}
	srv := &http.Server{Addr: net.JoinHostPort(ip, fmt.Sprint(JobPort)), Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	go h.reap(ctx)
	go h.watchPlays(ctx)
	for ctx.Err() == nil {
		if err := srv.ListenAndServe(); err != nil && ctx.Err() == nil {
			h.Logger.Warn("job service", "err", err)
			time.Sleep(3 * time.Second) // the mesh address may not be up yet
		}
	}
}

// reap stops jobs past their time and forgets finished ones.
func (h *JobHost) reap(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			running, err := h.Runner.Running(ctx)
			if err != nil {
				continue
			}
			alive := map[string]bool{}
			for _, id := range running {
				alive[id] = true
			}
			h.mu.Lock()
			for id, j := range h.jobs {
				switch {
				case !alive[id]:
					if rel := h.nets[id]; rel != nil {
						rel()
						delete(h.nets, id)
					}
					if j.Running {
						j.Running = false
					} else if now.Sub(j.Until) > time.Hour {
						delete(h.jobs, id)
					}
				case now.After(j.Until):
					go h.Runner.Stop(context.Background(), id)
				}
			}
			h.mu.Unlock()
		}
	}
}

// caller authenticates a request: a signed request from a device of this
// network that isn't cut off.
func (h *JobHost) caller(r *http.Request) (roles.Member, string, error) {
	c, err := coord.VerifySignedRequest(r, h.Anchors, &h.replays)
	if err != nil {
		return roles.Member{}, "", err
	}
	net := h.N.Network()
	d, ok := net.Device(c.Name)
	if !ok || d.PublicKey != c.PublicKey || net.IsCutOff(d.PublicKey) {
		return roles.Member{}, "", errors.New("not a device of this network")
	}
	return d.Member(), d.Name, nil
}

func (h *JobHost) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m, dev, err := h.caller(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	owner := roles.MemberKey(m)
	if strings.HasPrefix(r.URL.Path, "/v1/containers") {
		h.containers(w, r, m, owner)
		return
	}
	if rest, ok := strings.CutPrefix(r.URL.Path, "/v1/space/"); ok {
		h.space(w, r, m, owner, rest)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/jobs")
	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/play/"):
		h.play(w, r, m, owner, dev, strings.TrimPrefix(path, "/play/"))
	case r.Method == http.MethodPost && path == "":
		var req JobRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		j, status, err := h.start(r.Context(), m, owner, dev, req)
		if err != nil {
			http.Error(w, err.Error(), status)
			return
		}
		writeJob(w, j)
	case r.Method == http.MethodGet && path == "":
		h.mu.Lock()
		out := []Job{}
		for _, j := range h.jobs {
			if j.Owner == owner {
				out = append(out, *j)
			}
		}
		h.mu.Unlock()
		sort.Slice(out, func(i, k int) bool { return out[i].Started.Before(out[k].Started) })
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	case strings.HasSuffix(path, "/logs") && r.Method == http.MethodGet:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/logs")
		if !h.owns(id, owner) {
			http.Error(w, "no such job", http.StatusNotFound)
			return
		}
		logs, err := h.Runner.Logs(r.Context(), id, 500)
		if err != nil {
			http.Error(w, err.Error(), http.StatusGone)
			return
		}
		io.WriteString(w, logs)
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/"):
		id := strings.TrimPrefix(path, "/")
		if !h.owns(id, owner) {
			http.Error(w, "no such job", http.StatusNotFound)
			return
		}
		h.Runner.Stop(r.Context(), id)
		h.mu.Lock()
		if j := h.jobs[id]; j != nil {
			j.Running = false
		}
		h.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func writeJob(w http.ResponseWriter, j Job) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(j)
}

func (h *JobHost) owns(id, owner string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	j := h.jobs[id]
	return j != nil && j.Owner == owner
}

func (h *JobHost) start(ctx context.Context, m roles.Member, owner, dev string, req JobRequest) (Job, int, error) {
	offer := h.Offers.Compute()
	if offer == nil {
		return Job{}, http.StatusNotFound, errors.New("this machine offers no compute")
	}
	if !h.Offers.ComputeGranted(m) {
		return Job{}, http.StatusForbidden, errors.New("you have no (unused) grant to run jobs here")
	}
	if req.CPUs == 0 {
		req.CPUs = offer.CPUs
	}
	if req.MemoryMB == 0 {
		req.MemoryMB = offer.MemoryMB
	}
	if req.Minutes == 0 {
		req.Minutes = offer.MaxMinutes
	}
	switch {
	case req.CPUs > offer.CPUs || req.MemoryMB > offer.MemoryMB || req.Minutes > offer.MaxMinutes:
		return Job{}, http.StatusBadRequest, fmt.Errorf("over this machine's limits (%.1f CPUs, %d MB, %d minutes)", offer.CPUs, offer.MemoryMB, offer.MaxMinutes)
	case req.GPU && !offer.GPU:
		return Job{}, http.StatusBadRequest, errors.New("this machine doesn't offer its GPU")
	case !imageAllowed(req.Image, offer.Images):
		return Job{}, http.StatusForbidden, fmt.Errorf("image not allowed here (allowed: %s)", strings.Join(offer.Images, ", "))
	}
	h.mu.Lock()
	n := 0
	for _, j := range h.jobs {
		if j.Running {
			n++
		}
	}
	h.mu.Unlock()
	if n >= offer.Concurrent {
		return Job{}, http.StatusServiceUnavailable, errors.New("this machine is running as many jobs as it offers; try later")
	}
	b := make([]byte, 5)
	rand.Read(b)
	id := "j" + hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(owner))
	data, err := h.Runner.DataDir(hex.EncodeToString(sum[:8]))
	if err != nil {
		return Job{}, http.StatusInternalServerError, err
	}
	spec := sandbox.Spec{ID: id, Image: req.Image, Cmd: req.Cmd, Env: req.Env, CPUs: req.CPUs, MemoryMB: req.MemoryMB,
		GPU: req.GPU, DataDir: data, Labels: map[string]string{"owner": hex.EncodeToString(sum[:8])}}
	if err := spec.Validate(); err != nil {
		return Job{}, http.StatusBadRequest, err
	}
	j := &Job{ID: id, Host: h.N.Status().Name, Image: req.Image, Owner: owner, Started: time.Now().UTC(),
		Until: time.Now().UTC().Add(time.Duration(req.Minutes) * time.Minute), Running: true}
	// The way out comes first, so the job never runs without it (and never
	// with anything else).
	var release func()
	if req.Exit != nil {
		jn, err := JobNetFrom(*req.Exit)
		if err != nil {
			return Job{}, http.StatusBadRequest, err
		}
		ns, rel, err := h.Runner.NetNS(ctx)
		if err != nil {
			return Job{}, http.StatusInternalServerError, err
		}
		jn.Name = "rlj-" + id[1:9]
		if err := jn.Attach(ns); err != nil {
			rel()
			return Job{}, http.StatusBadRequest, fmt.Errorf("the job's way out: %v", err)
		}
		spec.NetNS, spec.DNS, release = ns, req.Exit.DNS, rel
		j.Network, j.Exit = true, req.Exit.Name
	}
	if _, err := h.Runner.Start(ctx, spec); err != nil {
		if release != nil {
			release()
		}
		h.Logger.Warn("job failed to start", "job", id, "owner", owner, "err", err)
		return Job{}, http.StatusInternalServerError, fmt.Errorf("the job didn't start: %v", err)
	}
	h.mu.Lock()
	h.jobs[id] = j
	if release != nil {
		h.nets[id] = release
	}
	h.mu.Unlock()
	h.Logger.Info("job started", "job", id, "image", req.Image, "for", dev, "network", j.Network)
	return *j, http.StatusOK, nil
}

func imageAllowed(image string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if strings.HasPrefix(image, a) {
			return true
		}
	}
	return false
}

// --- the guest

// JobClient runs this owner's jobs on hosts: it opens a job exit through
// this device for each (when asked) and closes it when the job is gone.
type JobClient struct {
	// Ways gets containers their ways out, through the owner's network.
	Ways   *Ways
	N      *node.Node
	Src    coord.Peer
	Offers *Offers // this device's own offers (job exits); nil: no egress possible

	mu        sync.Mutex
	mine      map[string]string  // "host/id" → job exit name
	playExits map[string]JobExit // "host/play/resource" → its exit
}

func (c *JobClient) hostURL(host string) (string, error) {
	d, ok := c.N.Network().Device(host)
	if !ok {
		return "", notThere(host, "", fmt.Sprintf("no device %q in your view of the network", host))
	}
	return "http://" + net.JoinHostPort(d.MeshIP, fmt.Sprint(JobPort)), nil
}

func (c *JobClient) call(ctx context.Context, method, host, path string, in, out any) error {
	base, err := c.hostURL(host)
	if err != nil {
		return err
	}
	var body []byte
	if in != nil {
		body, _ = json.Marshal(in)
	}
	resp, err := c.Src.PeerRequest(ctx, method, base+"/v1/jobs"+path, body)
	if err != nil {
		return reachErr(host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%s: %s", host, strings.TrimSpace(string(msg)))
	}
	if out == nil {
		return nil
	}
	if s, ok := out.(*string); ok {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		*s = string(b)
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Run starts a job on host; with egress, through a job exit on this device.
func (c *JobClient) Run(ctx context.Context, host string, req JobRequest, egress bool) (Job, error) {
	var exitName string
	if egress {
		if c.Offers == nil {
			return Job{}, errors.New("this device can't be its jobs' way out (it doesn't forward: -share=false, or not Linux)")
		}
		b := make([]byte, 4)
		rand.Read(b)
		exitName = "job-" + hex.EncodeToString(b)
		je, err := c.Offers.AddJobExit(exitName)
		if err != nil {
			return Job{}, err
		}
		req.Exit = &je
		// Give the gateway a moment to admit the new handout.
		time.Sleep(2 * time.Second)
	}
	var j Job
	if err := c.call(ctx, http.MethodPost, host, "", req, &j); err != nil {
		if exitName != "" {
			c.Offers.RemoveJobExit(exitName)
		}
		return Job{}, err
	}
	if exitName != "" {
		c.mu.Lock()
		if c.mine == nil {
			c.mine = map[string]string{}
		}
		c.mine[host+"/"+j.ID] = exitName
		c.mu.Unlock()
	}
	return j, nil
}

// List asks every host this device can see for this owner's jobs.
func (c *JobClient) List(ctx context.Context) []Job {
	out := []Job{}
	self := c.N.Status().Name
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, d := range c.N.Network().Devices {
		if d.Name == self {
			continue
		}
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			var js []Job
			if c.call(cctx, http.MethodGet, host, "", nil, &js) == nil {
				mu.Lock()
				out = append(out, js...)
				mu.Unlock()
			}
		}(d.Name)
	}
	wg.Wait()
	sort.Slice(out, func(i, k int) bool { return out[i].Started.Before(out[k].Started) })
	c.closeFinished(out)
	return out
}

// closeFinished closes the job exits of jobs that aren't running anymore.
func (c *JobClient) closeFinished(seen []Job) {
	running := map[string]bool{}
	for _, j := range seen {
		if j.Running {
			running[j.Host+"/"+j.ID] = true
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, exit := range c.mine {
		if strings.Contains(k, "/play/") {
			continue // play sessions' exits end with the hold (closePlayExits)
		}
		if !running[k] {
			c.Offers.RemoveJobExit(exit)
			delete(c.mine, k)
		}
	}
}

// Logs fetches a job's output.
func (c *JobClient) Logs(ctx context.Context, host, id string) (string, error) {
	var s string
	err := c.call(ctx, http.MethodGet, host, "/"+id+"/logs", nil, &s)
	return s, err
}

// Stop ends a job and closes its way out.
func (c *JobClient) Stop(ctx context.Context, host, id string) error {
	if err := c.call(ctx, http.MethodDelete, host, "/"+id, nil, nil); err != nil {
		return err
	}
	c.mu.Lock()
	exit, ok := c.mine[host+"/"+id]
	delete(c.mine, host+"/"+id)
	c.mu.Unlock()
	if ok {
		c.Offers.RemoveJobExit(exit)
	}
	return nil
}

// Sweep closes finished jobs' exits now and then.
func (c *JobClient) Sweep(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.mu.Lock()
			n := len(c.mine)
			c.mu.Unlock()
			if n > 0 {
				c.List(ctx)
				c.closePlayExits()
			}
		}
	}
}

// API adapts the client to the agent API.
func (c *JobClient) API() agentapi.JobsControl { return jobsAPI{c} }

type jobsAPI struct{ c *JobClient }

func (a jobsAPI) Space(ctx context.Context, method, host, pathQuery string, body []byte) (*http.Response, error) {
	return a.c.SpaceRequest(ctx, method, host, pathQuery, body)
}

// Run takes {"host", "egress", and the JobRequest fields}.
func (a jobsAPI) Run(ctx context.Context, raw json.RawMessage) (any, error) {
	var req struct {
		JobRequest
		Host   string `json:"host"`
		Egress bool   `json:"egress"`
	}
	if err := json.Unmarshal(raw, &req); err != nil || req.Host == "" || req.Image == "" {
		return nil, errors.New("host and image are required")
	}
	req.JobRequest.Exit = nil
	return a.c.Run(ctx, req.Host, req.JobRequest, req.Egress)
}

func (a jobsAPI) List(ctx context.Context) any { return a.c.List(ctx) }
func (a jobsAPI) Logs(ctx context.Context, host, id string) (string, error) {
	return a.c.Logs(ctx, host, id)
}
func (a jobsAPI) Stop(ctx context.Context, host, id string) error { return a.c.Stop(ctx, host, id) }

func (a jobsAPI) Play(ctx context.Context, host, resource string, codecs []string, egress bool) (net.Conn, error) {
	return a.c.Play(ctx, host, resource, codecs, egress)
}
