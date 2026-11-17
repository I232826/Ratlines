package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ratlines/pkg/cert"
	"ratlines/pkg/enroll"
	"ratlines/pkg/identity"
)

// runEnroll is -enroll URL: sign in with GitHub/Google/Microsoft to get
// this device's certificate. The keys are made here and never leave the
// device; only their public halves are sent.
func runEnroll(server, name, stateDir, rolesCSV string) error {
	if name == "" {
		return fmt.Errorf("-enroll needs -name (what this device should be called)")
	}
	id, err := identity.LoadOrCreate(stateDir)
	if err != nil {
		return err
	}
	signer, err := cert.LoadOrCreateSigningIdentity(stateDir)
	if err != nil {
		return err
	}
	var roles []string
	for _, r := range strings.Split(rolesCSV, ",") {
		if r = strings.TrimSpace(r); r != "" {
			roles = append(roles, r)
		}
	}
	base := strings.TrimRight(server, "/")
	body, _ := json.Marshal(enroll.StartRequest{Name: name, WireGuardKey: id.PublicKey.String(), SigningKey: signer.PublicKeyHex(), Roles: roles})
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Post(base+"/v1/enroll/start", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("can't reach the enrollment server: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		resp.Body.Close()
		return fmt.Errorf("enrollment refused: %s", strings.TrimSpace(string(msg)))
	}
	var st enroll.StartResponse
	err = json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if err != nil {
		return err
	}

	fmt.Printf("\nTo enroll %q, open this link on any device and sign in:\n\n    %s\n\n", name, st.LoginURL)
	fmt.Printf("Approve only if the page shows this code:  %s\n\nWaiting", st.Code)

	deadline := time.Now().Add(time.Duration(st.ExpiresIn) * time.Second)
	poll := base + "/v1/enroll/poll?id=" + url.QueryEscape(st.ID) + "&token=" + url.QueryEscape(st.PollToken)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		resp, err := client.Get(poll)
		if err != nil {
			fmt.Print("!")
			continue
		}
		switch resp.StatusCode {
		case http.StatusAccepted:
			resp.Body.Close()
			fmt.Print(".")
			continue
		case http.StatusOK:
			var res enroll.Result
			err := json.NewDecoder(resp.Body).Decode(&res)
			resp.Body.Close()
			if err != nil {
				return err
			}
			return saveEnrollment(stateDir, name, server, res)
		default:
			var e struct {
				Error string `json:"error"`
			}
			json.NewDecoder(resp.Body).Decode(&e)
			resp.Body.Close()
			if e.Error == "" {
				e.Error = resp.Status
			}
			return fmt.Errorf("\nenrollment failed: %s", e.Error)
		}
	}
	return fmt.Errorf("\nthe link expired before anyone approved it; run -enroll again")
}

func saveEnrollment(stateDir, name, server string, res enroll.Result) error {
	raw, err := json.MarshalIndent(res.Cert, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(stateDir, "device.cert")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return err
	}
	fmt.Printf("\n\nEnrolled as %q with roles %s. Certificate saved to %s", name, strings.Join(res.Cert.Roles, ", "), path)
	if res.Cert.ExpiresAt != 0 {
		fmt.Printf(" (valid until %s)", time.Unix(res.Cert.ExpiresAt, 0).Format("2006-01-02"))
	}
	fmt.Println(".")
	if res.MeshIP != "" {
		fmt.Printf("Mesh address: %s. Start the agent with:\n\n    ratlines-agent -name %s -coordinator %s\n\n", res.MeshIP, name, strings.TrimRight(server, "/"))
	}
	return nil
}
