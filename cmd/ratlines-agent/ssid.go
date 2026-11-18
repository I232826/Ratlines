package main

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// currentSSID is the Wi-Fi network this machine is on, via NetworkManager
// (empty if none, or without nmcli).
func currentSSID() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nmcli", "-t", "-f", "active,ssid", "dev", "wifi").Output()
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(out), "\n") {
		if ssid, ok := strings.CutPrefix(l, "yes:"); ok {
			return ssid
		}
	}
	return ""
}
