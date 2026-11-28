package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"

	"github.com/I232826/ratlines/pkg/agentapi"
	"net/http"
	"strings"
)

// runLostCLI reports a device lost, takes devices out of lost mode, or
// shows a lost device's reports.
func runLostCLI(sock, lost, found, reports string, reportTo, reportDNS []string) error {
	switch {
	case lost != "":
		v, err := agentCall(sock, http.MethodPost, "/lost", map[string]any{"device": lost, "report_to": reportTo, "report_dns": reportDNS})
		if err != nil {
			return err
		}
		fmt.Printf("%s is cut off and in lost mode.", lost)
		if v["mutual"] == true {
			fmt.Print(" It had reported this device lost too: both are cut off until your identity decides (-found on the device holding it).")
		}
		fmt.Println()
	case found != "":
		var keep []string
		for _, d := range strings.Split(found, ",") {
			if d = strings.TrimSpace(d); d != "" {
				keep = append(keep, d)
			}
		}
		if _, err := agentCall(sock, http.MethodPost, "/lost/resolve", map[string]any{"keep": keep}); err != nil {
			return err
		}
		fmt.Printf("Back: %s.\n", strings.Join(keep, ", "))
	default:
		req, _ := http.NewRequest(http.MethodGet, "http://agent/lost/"+url.PathEscape(reports)+"/reports", nil)
		resp, err := agentapi.Client(sock).Do(req)
		if err != nil {
			return fmt.Errorf("can't reach the running agent: %w", err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			return fmt.Errorf("%s", strings.TrimSpace(string(raw)))
		}
		var out []map[string]any
		json.Unmarshal(raw, &out)
		if len(out) == 0 {
			fmt.Println("No reports yet.")
			return nil
		}
		pretty, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(pretty))
	}
	return nil
}
