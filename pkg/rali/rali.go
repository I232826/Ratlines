// Package rali is Ratlines, short: the everyday command next to the
// agent. The agent binary runs it when called as "rali" (a link to it).
//
//	rali ssh NAME                 a shell in your container NAME (or HOST/NAME)
//	rali box                      your containers, and the machines that let you keep some
//	rali box new HOST NAME [-image IMAGE] [-no-internet]
//	rali box start|stop|rm NAME
//	rali -anything …              the same as ratlines-agent -anything …
//
// It talks to the agent on this machine ($RATLINES_SOCKET, or
// /run/ratlines/agent.sock).
package rali

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/I232826/Ratlines/pkg/rshell"
)

func socket() string {
	if s := os.Getenv("RATLINES_SOCKET"); s != "" {
		return s
	}
	for _, p := range []string{"/run/ratlines/agent.sock", filepath.Join(os.Getenv("HOME"), ".local/state/ratlines/agent.sock")} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "/run/ratlines/agent.sock"
}

func client() *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket())
	}}}
}

func call(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, _ := json.Marshal(in)
		body = strings.NewReader(string(raw))
	}
	req, _ := http.NewRequest(method, "http://agent"+path, body)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client().Do(req)
	if err != nil {
		return fmt.Errorf("can't reach the Ratlines agent on this machine (%s): %w", socket(), err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return errors.New(strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

type container struct {
	ID, Name, Host, Image string
	Running, Internet     bool
}

type list struct {
	Containers []container `json:"containers"`
	Hosts      []string    `json:"hosts"`
}

func containers() (list, error) {
	var l list
	err := call(http.MethodGet, "/containers", nil, &l)
	return l, err
}

// find is NAME or HOST/NAME among the owner's containers.
func find(arg string) (container, error) {
	l, err := containers()
	if err != nil {
		return container{}, err
	}
	host, name, scoped := strings.Cut(arg, "/")
	if !scoped {
		host, name = "", arg
	}
	var hits []container
	for _, c := range l.Containers {
		if c.Name == name && (host == "" || c.Host == host) {
			hits = append(hits, c)
		}
	}
	switch len(hits) {
	case 0:
		return container{}, fmt.Errorf("no container %q (rali box lists yours)", arg)
	case 1:
		return hits[0], nil
	}
	return container{}, fmt.Errorf("%q is on several machines: say which, like %s/%s", name, hits[0].Host, name)
}

func ssh(arg string) error {
	c, err := find(arg)
	if err != nil {
		return err
	}
	conn, err := net.Dial("unix", socket())
	if err != nil {
		return err
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET /containers/%s/%s/shell HTTP/1.1\r\nHost: agent\r\nConnection: Upgrade\r\nUpgrade: rshell\r\n\r\n", c.Host, c.ID)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("%s", strings.TrimSpace(string(msg)))
	}
	in := int(os.Stdin.Fd())
	restore, err := rshell.Raw(in)
	if err == nil {
		defer restore()
	}
	w := rshell.NewWriter(conn)
	w.Resize(rshell.Size(in))
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	go func() {
		for range winch {
			w.Resize(rshell.Size(in))
		}
	}()
	go io.Copy(w, os.Stdin)
	for {
		t, p, err := rshell.Read(br)
		if err != nil {
			return nil // the connection ended
		}
		switch t {
		case rshell.FrameData:
			os.Stdout.Write(p)
		case rshell.FrameExit:
			if restore != nil {
				restore()
			}
			if len(p) > 0 && p[0] != 0 {
				os.Exit(int(p[0]))
			}
			return nil
		}
	}
}

func box(args []string) error {
	if len(args) == 0 {
		l, err := containers()
		if err != nil {
			return err
		}
		if len(l.Containers) == 0 {
			fmt.Println("No containers yet.")
		} else {
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tMACHINE\tSTATE\tIMAGE")
			for _, c := range l.Containers {
				state := "stopped"
				if c.Running {
					state = "running"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", c.Name, c.Host, state, c.Image)
			}
			tw.Flush()
		}
		if len(l.Hosts) > 0 {
			fmt.Printf("\nMachines that let you keep containers: %s\n", strings.Join(l.Hosts, ", "))
		} else {
			fmt.Println("\nNo machine lets you keep containers yet.")
		}
		return nil
	}
	switch args[0] {
	case "new":
		fs := flag.NewFlagSet("new", flag.ExitOnError)
		image := fs.String("image", "", "container image (default: Debian)")
		noNet := fs.Bool("no-internet", false, "no way out to the internet")
		if len(args) < 3 {
			return errors.New("rali box new HOST NAME [-image IMAGE] [-no-internet]")
		}
		fs.Parse(args[3:])
		var c container
		if err := call(http.MethodPost, "/containers", map[string]any{"host": args[1], "name": args[2], "image": *image, "internet": !*noNet}, &c); err != nil {
			return err
		}
		fmt.Printf("%s is running on %s. Get in with:\n\n    rali ssh %s\n\n", c.Name, c.Host, c.Name)
		return nil
	case "start", "stop", "rm":
		if len(args) < 2 {
			return fmt.Errorf("rali box %s NAME", args[0])
		}
		c, err := find(args[1])
		if err != nil {
			return err
		}
		if args[0] == "rm" {
			return call(http.MethodDelete, "/containers/"+c.Host+"/"+c.ID, nil, nil)
		}
		return call(http.MethodPost, "/containers/"+c.Host+"/"+c.ID+"/"+args[0], nil, nil)
	}
	return fmt.Errorf("rali box: ls, new, start, stop or rm")
}

const usage = `rali is Ratlines, short.

  rali ssh NAME                a shell in your container NAME (or MACHINE/NAME)
  rali box                     your containers, and the machines that let you keep some
  rali box new MACHINE NAME    a container of yours on MACHINE (-image IMAGE, -no-internet)
  rali box start|stop|rm NAME
  rali -anything               ratlines-agent -anything (rali -pair, rali -backup FILE, …)
`

func Main() {
	args := os.Args[1:]
	var err error
	switch {
	case len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help":
		fmt.Print(usage)
		return
	case args[0] == "ssh" && len(args) == 2:
		err = ssh(args[1])
	case args[0] == "box":
		err = box(args[1:])
	case strings.HasPrefix(args[0], "-"):
		agent, lerr := exec.LookPath("ratlines-agent")
		if lerr != nil {
			agent = filepath.Join(filepath.Dir(os.Args[0]), "ratlines-agent")
		}
		err = syscall.Exec(agent, append([]string{"ratlines-agent"}, args...), os.Environ())
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "rali:", err)
		os.Exit(1)
	}
}
