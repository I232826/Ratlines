package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/I232826/ratlines/pkg/cert"
	"github.com/I232826/ratlines/pkg/enroll"
	"github.com/I232826/ratlines/pkg/identity"
)

// runEnroll is -enroll URL: sign in with GitHub/Google/Microsoft to get
// this device's certificate. The keys are made here and never leave the
// device; only their public halves are sent.
func runEnroll(server, name, stateDir, rolesCSV, ownerName string) error {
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
	// This device becomes the owner's main device: it makes the owner key,
	// which the login certifies once; further devices join through it.
	ownerKey, err := cert.NewOwnerKey(stateDir)
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := enroll.Begin(ctx, server, enroll.StartRequest{Name: name, WireGuardKey: id.PublicKey.String(), SigningKey: signer.PublicKeyHex(),
		Roles: roles, OwnerName: ownerName, OwnerKey: ownerKey.PublicKeyHex()})
	if err != nil {
		return err
	}

	fmt.Printf("\nTo enroll %q, open this link on any device and sign in:\n\n    %s\n\n", name, st.LoginURL)
	fmt.Printf("Approve only if the page shows this code:  %s\n\nWaiting", st.Code)
	res, err := enroll.Wait(ctx, server, st, func(ok bool) {
		if ok {
			fmt.Print(".")
		} else {
			fmt.Print("!")
		}
	})
	if err != nil {
		if strings.Contains(err.Error(), "expired") {
			return fmt.Errorf("\nthe link expired before anyone approved it; run -enroll again")
		}
		return fmt.Errorf("\n%w", err)
	}
	return saveEnrollment(stateDir, name, server, res)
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
	if res.OwnerCert != nil {
		if err := cert.SaveOwnerCert(stateDir, *res.OwnerCert); err != nil {
			return err
		}
	}
	fmt.Printf("\n\nEnrolled as %q with roles %s. Certificate saved to %s", name, strings.Join(res.Cert.Roles, ", "), path)
	if res.Cert.ExpiresAt != 0 {
		fmt.Printf(" (valid until %s)", time.Unix(res.Cert.ExpiresAt, 0).Format("2006-01-02"))
	}
	fmt.Println(".")
	if res.OwnerCert != nil {
		fmt.Printf("This is your main device: it holds your identity in the network (%s). Add your other devices from here (-pair).\n",
			cert.Owner{ID: res.OwnerCert.Owner, Name: res.OwnerCert.OwnerName})
	}
	if res.MeshIP != "" {
		fmt.Printf("Mesh address: %s. Start the agent with:\n\n    ratlines-agent -name %s -coordinator %s\n\n", res.MeshIP, name, strings.TrimRight(server, "/"))
	}
	return nil
}
