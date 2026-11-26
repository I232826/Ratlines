package agent

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"syscall"
	"time"
)

// Meeting is this machine as a meeting point (decentralized mode): others
// find the network through it. Switching it rewrites the p2p config and
// starts the agent again with it.
type Meeting struct {
	ConfigPath string
	Runtime    *P2PRuntime
	Logger     *slog.Logger
}

// View is GET /meeting-point.
func (m *Meeting) View() any {
	cfg, err := LoadP2PConfig(m.ConfigPath)
	v := map[string]any{"on": err == nil && cfg.IsMeetingPoint(), "port": cfg.PublicPort}
	if m.Runtime != nil {
		if ip := m.Runtime.Node.PublicAddr(); ip.IsValid() {
			v["public_addr"] = ip.String()
		}
	}
	return v
}

// Set is PUT /meeting-point: on or off, and the port forwarded to it
// (0: its listen port).
func (m *Meeting) Set(on bool, port int) error {
	raw, err := os.ReadFile(m.ConfigPath)
	if err != nil {
		return errors.New("no p2p config here")
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		return err
	}
	c["meeting_point"] = on
	if port > 0 {
		c["public_port"] = port
	} else {
		delete(c, "public_port")
	}
	out, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(m.ConfigPath, out, 0o600); err != nil {
		return err
	}
	m.Logger.Info("meeting point", "on", on, "port", port)
	go func() {
		time.Sleep(time.Second) // the answer goes out first
		exe, _ := os.Executable()
		syscall.Exec(exe, os.Args, os.Environ())
	}()
	return nil
}
