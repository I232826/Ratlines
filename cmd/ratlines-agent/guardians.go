package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"ratlines/pkg/secretfile"
	"strings"
	"time"

	"ratlines/pkg/agent"
	"ratlines/pkg/agentapi"
	"ratlines/pkg/cert"
	"ratlines/pkg/coord"
	"ratlines/pkg/guardian"
	"ratlines/pkg/identity"
)

// runGuardians chooses guardians (on the main device), or shows them.
func runGuardians(sock, devices string, k int) error {
	if devices == "" {
		v, err := agentCall(sock, http.MethodGet, "/guardians", nil)
		if err != nil {
			return err
		}
		raw, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(raw))
		return nil
	}
	var ds []string
	for _, d := range strings.Split(devices, ",") {
		if d = strings.TrimSpace(d); d != "" {
			ds = append(ds, d)
		}
	}
	if k == 0 {
		k = len(ds)/2 + 1
	}
	if _, err := agentCall(sock, http.MethodPost, "/guardians", map[string]any{"devices": ds, "k": k}); err != nil {
		return err
	}
	fmt.Printf("Your identity is split among %d guardians; any %d of them can bring it back: %s\n", len(ds), k, strings.Join(ds, ", "))
	return nil
}

// runRelease hands this device's share to someone recovering, by the code
// they read out.
func runRelease(sock, code, owner string) error {
	v, err := agentCall(sock, http.MethodPost, "/guardians/release", map[string]string{"code": code, "owner": owner})
	if err != nil {
		return err
	}
	fmt.Printf("Handed your share for %s to the device showing %s.\n", v["owner"], guardian.NormalizeCode(code))
	return nil
}

// runRecoverIdentity brings the owner identity back onto this new device
// with shares from guardians, then certifies and registers this device.
func runRecoverIdentity(coordURL, name, stateDir string, roles []string) error {
	if name == "" || coordURL == "" {
		return fmt.Errorf("-recover-identity needs -name (this device) and -coordinator")
	}
	if _, err := cert.LoadOwnerIdentity(stateDir); err == nil {
		return fmt.Errorf("%s already holds an identity", stateDir)
	}
	coordURL = strings.TrimRight(coordURL, "/")
	rk, err := guardian.NewRecoveryKey()
	if err != nil {
		return err
	}
	post := func(path string, v any) (*http.Response, error) {
		raw, _ := json.Marshal(v)
		return http.Post(coordURL+path, "application/json", bytes.NewReader(raw))
	}
	resp, err := post("/v1/recover", map[string]any{"key": rk.PublicKey().Bytes(), "name": name})
	if err != nil {
		return err
	}
	var open struct{ ID, Code string }
	json.NewDecoder(resp.Body).Decode(&open)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("coordinator: %s", resp.Status)
	}
	fmt.Printf("\nTell your guardians this code. Each one enters it on their device:\n\n        %s\n\nWaiting for shares", open.Code)
	var rec *guardian.Recovered
	deadline := time.Now().Add(time.Hour)
	for rec == nil {
		if time.Now().After(deadline) {
			return fmt.Errorf("\nnot enough guardians answered within an hour; start again")
		}
		time.Sleep(3 * time.Second)
		resp, err := http.Get(coordURL + "/v1/recover/" + open.ID)
		if err != nil {
			continue
		}
		var got struct{ Shares []coord.SealedShare }
		json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&got)
		resp.Body.Close()
		var shares []guardian.Share
		for _, ss := range got.Shares {
			if s, err := guardian.Open(ss.Sealed, rk); err == nil {
				shares = append(shares, s)
			}
		}
		fmt.Printf("\rWaiting for shares: %d so far   ", len(shares))
		if len(shares) > 0 {
			rec, _ = guardian.Combine(shares)
		}
	}
	o := rec.Owner
	if err := cert.SaveOwnerKey(stateDir, o.Key); err != nil {
		return err
	}
	if err := cert.SaveOwnerCert(stateDir, o.Cert); err != nil {
		return err
	}
	if rec.ZKKey != nil {
		if err := secretfile.Write(filepath.Join(stateDir, "zk.key"), rec.ZKKey, 0o600); err != nil {
			return err
		}
	}
	id, err := identity.LoadOrCreate(stateDir)
	if err != nil {
		return err
	}
	signer, err := cert.LoadOrCreateSigningIdentity(stateDir)
	if err != nil {
		return err
	}
	if len(roles) == 0 {
		roles = o.Cert.Roles
	}
	c, err := cert.SignDeviceCert(name, id.PublicKey.String(), signer.PublicKeyHex(), roles, time.Time{}, o.Cert, o.Key)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw, _ := json.Marshal(map[string]any{"cert": c})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, coordURL+"/v1/recover/"+open.ID+"/register", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("\nregistering %s: %s", name, strings.TrimSpace(string(body)))
	}
	var reg struct {
		MeshIP string `json:"mesh_ip"`
	}
	json.Unmarshal(body, &reg)
	craw, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(filepath.Join(stateDir, "device.cert"), craw, 0o600); err != nil {
		return err
	}
	fmt.Printf("\n\nYour identity is back (%s). This device is %q, mesh address %s. Start the agent with:\n\n    ratlines-agent -name %s -coordinator %s\n\n",
		cert.Owner{ID: o.Cert.Owner, Name: o.Cert.OwnerName}, name, reg.MeshIP, name, coordURL)
	if rec.ZKKey != nil {
		fmt.Println("Your cloud key is back too.")
	}
	return nil
}

// runCloudLogin approves a cloud sign-in after showing who asks.
func runCloudLogin(sock, server, code string) error {
	if code == "" {
		return fmt.Errorf("usage: ratlines-agent -cloud-login https://cloud.example CODE")
	}
	q := "/cloud-login?server=" + url.QueryEscape(server) + "&code=" + url.QueryEscape(code)
	info, err := agentCall(sock, http.MethodGet, q, nil)
	if err != nil {
		return err
	}
	fmt.Printf("Sign in to %s\n  from %v\n  with %v\nApprove? [y/N] ", server, info["ip"], info["browser"])
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.ToLower(strings.TrimSpace(line)) != "y" {
		return fmt.Errorf("not approved")
	}
	v, err := agentCall(sock, http.MethodPost, "/cloud-login", map[string]string{"server": server, "code": code})
	if err != nil {
		return err
	}
	fmt.Printf("Signed in as %v.\n", v["name"])
	return nil
}

// loadCloudLogin is cloud sign-in with this device's certificate and
// signing key, when it has both (in any mode, coordinator or not).
func loadCloudLogin(stateDir, certFile string) *agent.CloudLogin {
	if certFile == "" {
		certFile = filepath.Join(stateDir, "device.cert")
	}
	raw, err := os.ReadFile(certFile)
	if err != nil {
		return nil
	}
	var c cert.Certificate
	if json.Unmarshal(raw, &c) != nil {
		return nil
	}
	key, err := cert.LoadSigningIdentity(stateDir)
	if err != nil || key.PublicKeyHex() != c.SigningKey {
		return nil
	}
	return &agent.CloudLogin{Cert: c, Key: key}
}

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
