package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// runRemove takes this machine out of every network it's in (it revokes
// itself there, so it isn't listed as a device that's off) and deletes
// what Ratlines keeps here. The package itself goes with apt or dnf.
func runRemove() error {
	if os.Geteuid() != 0 {
		return errors.New("removing Ratlines stops its service and deletes its keys: run it with sudo")
	}
	socks, _ := filepath.Glob("/run/ratlines/*.sock")
	name := ""
	for _, s := range socks {
		var st struct {
			Name string `json:"name"`
		}
		if err := sockCall(s, http.MethodGet, "/status", &st); err == nil && st.Name != "" && filepath.Base(s) == "agent.sock" {
			name = st.Name
		}
	}
	if name == "" {
		h, _ := os.Hostname()
		name = h
	}
	fmt.Printf("This takes %s out of all its networks and deletes its keys here (%s).\nIts other devices and the networks stay as they are. Type %q to go on: ", name, serviceDir, name)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.TrimSpace(line) != name {
		return errors.New("left as it was")
	}
	// Further networks first, the first one last: it keeps the others' services.
	for i := range socks {
		s := socks[len(socks)-1-i]
		if err := sockCall(s, http.MethodPost, "/leave", nil); err != nil {
			if strings.Contains(err.Error(), "co-owned") {
				return fmt.Errorf("%s: %v", strings.TrimSuffix(filepath.Base(s), ".sock"), err)
			}
			fmt.Printf("%s: %v (the others there see it go quiet instead)\n", strings.TrimSuffix(filepath.Base(s), ".sock"), err)
		}
	}
	units, _ := filepath.Glob("/etc/systemd/system/ratlines-agent-?.service")
	stop := []string{"disable", "--now", "ratlines-agent.service"}
	for _, u := range units {
		stop = append(stop, filepath.Base(u))
	}
	exec.Command("systemctl", stop...).Run()
	for _, u := range units {
		os.Remove(u)
		os.RemoveAll(u + ".d")
	}
	os.RemoveAll("/etc/systemd/system/ratlines-agent.service.d")
	exec.Command("systemctl", "daemon-reload").Run()
	if err := os.RemoveAll(serviceDir); err != nil {
		return err
	}
	os.RemoveAll("/run/ratlines")
	fmt.Printf("Ratlines is off this machine. Remove the package too: sudo apt purge ratlines (or sudo dnf remove ratlines)\n")
	return nil
}

// sockCall is one request to an agent's control socket.
func sockCall(sock, method, path string, out any) error {
	c := http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
	req, _ := http.NewRequest(method, "http://agent"+path, nil)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return errors.New(strings.TrimSpace(string(raw)))
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}
