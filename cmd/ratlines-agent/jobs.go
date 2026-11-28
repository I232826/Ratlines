package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/agentapi"
)

type jobsCLI struct {
	offer, host, image, logs, stop string
	egress, gpu, list              bool
	minutes                        int
	cmd                            []string
}

func runJobsCLI(sock string, c jobsCLI) error {
	cl := agentapi.Client(sock)
	do := func(method, path string, body any) ([]byte, error) {
		var rd io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rd = bytes.NewReader(raw)
		}
		req, _ := http.NewRequest(method, "http://agent"+path, rd)
		req.Header.Set("Content-Type", "application/json")
		resp, err := cl.Do(req)
		if err != nil {
			return nil, fmt.Errorf("can't reach the running agent: %w", err)
		}
		defer resp.Body.Close()
		if err := agentapi.ReadError(resp); err != nil {
			return nil, err
		}
		return io.ReadAll(resp.Body)
	}
	split := func(s string) (string, string, error) {
		h, id, ok := strings.Cut(s, "/")
		if !ok || h == "" || id == "" {
			return "", "", fmt.Errorf("HOST/ID, as -jobs shows it")
		}
		return h, id, nil
	}
	switch {
	case c.offer != "":
		var body any
		if c.offer != "off" {
			if err := json.Unmarshal([]byte(c.offer), &body); err != nil {
				return fmt.Errorf("-offer-compute: JSON or off: %w", err)
			}
		}
		if _, err := do(http.MethodPut, "/offers/compute", body); err != nil {
			return err
		}
		if c.offer == "off" {
			fmt.Println("compute no longer offered")
		} else {
			fmt.Println("compute offered; grant it with -grant @compute -to …")
		}
	case c.host != "":
		if c.image == "" {
			return fmt.Errorf("-run HOST needs -image")
		}
		out, err := do(http.MethodPost, "/jobs", map[string]any{"host": c.host, "image": c.image, "cmd": c.cmd,
			"egress": c.egress, "gpu": c.gpu, "minutes": c.minutes})
		if err != nil {
			return err
		}
		var j struct {
			ID, Host string
			Network  bool
			Until    time.Time
		}
		json.Unmarshal(out, &j)
		net := "no network"
		if j.Network {
			net = "internet through this device"
		}
		fmt.Printf("started %s/%s (%s, until %s)\n", j.Host, j.ID, net, j.Until.Local().Format("15:04"))
	case c.logs != "":
		h, id, err := split(c.logs)
		if err != nil {
			return err
		}
		out, err := do(http.MethodGet, "/jobs/"+h+"/"+id+"/logs", nil)
		if err != nil {
			return err
		}
		os.Stdout.Write(out)
	case c.stop != "":
		h, id, err := split(c.stop)
		if err != nil {
			return err
		}
		if _, err := do(http.MethodDelete, "/jobs/"+h+"/"+id, nil); err != nil {
			return err
		}
		fmt.Println("stopped")
	case c.list:
		out, err := do(http.MethodGet, "/jobs", nil)
		if err != nil {
			return err
		}
		var js []struct {
			ID, Host, Image string
			Running         bool
			Until           time.Time
		}
		json.Unmarshal(out, &js)
		if len(js) == 0 {
			fmt.Println("no jobs")
		}
		for _, j := range js {
			state := "finished"
			if j.Running {
				state = "running until " + j.Until.Local().Format("15:04")
			}
			fmt.Printf("%s/%s  %s  %s\n", j.Host, j.ID, j.Image, state)
		}
	}
	return nil
}
