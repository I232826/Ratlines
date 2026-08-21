// Command ratlines-agent is the node daemon: it runs on servers,
// desktops, and (via gomobile) Android, joining the mesh, the CRDT
// store, and enforcing this device's role-scoped view of the network.
package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"

	"ratlines/pkg/identity"
)

func main() {
	dir, err := configDir()
	if err != nil {
		log.Fatalf("ratlines-agent: %v", err)
	}

	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		log.Fatalf("ratlines-agent: load identity: %v", err)
	}

	fmt.Printf("device public key: %s\n", id.PublicKey)
	fmt.Printf("identity stored in: %s\n", dir)
	fmt.Println("mesh, coordination, and role enforcement are not implemented yet — see ARCHITECTURE.md")
}

// configDir returns the directory this device's identity and local
// state are stored in, creating it if necessary.
func configDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	dir := filepath.Join(base, "ratlines")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create config dir: %w", err)
	}
	return dir, nil
}
