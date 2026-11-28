package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/I232826/ratlines/pkg/agent"
	"github.com/I232826/ratlines/pkg/agentapi"
)

func runJobNetCLI(sock, open, closeName, attach, cfgPath string) error {
	c := agentapi.Client(sock)
	switch {
	case open != "":
		raw, _ := json.Marshal(map[string]string{"name": open})
		resp, err := c.Post("http://agent/job-exits", "application/json", bytes.NewReader(raw))
		if err != nil {
			return fmt.Errorf("can't reach the running agent: %w", err)
		}
		defer resp.Body.Close()
		if err := agentapi.ReadError(resp); err != nil {
			return err
		}
		_, err = io.Copy(os.Stdout, resp.Body)
		return err
	case closeName != "":
		req, _ := http.NewRequest(http.MethodDelete, "http://agent/job-exits/"+closeName, nil)
		resp, err := c.Do(req)
		if err != nil {
			return fmt.Errorf("can't reach the running agent: %w", err)
		}
		defer resp.Body.Close()
		return agentapi.ReadError(resp)
	default:
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			return fmt.Errorf("-attach-job needs -job-config: %w", err)
		}
		var je agent.JobExit
		if err := json.Unmarshal(raw, &je); err != nil {
			return err
		}
		jn, err := agent.JobNetFrom(je)
		if err != nil {
			return err
		}
		return jn.Attach(attach)
	}
}
