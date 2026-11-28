package agent

import (
	"os"
	"strings"
)

// MobileChassis tells whether this machine is mobile: a laptop, tablet or
// other portable machine, by the chassis type its firmware reports
// (SMBIOS). Mobile devices never carry the owner key and never configure
// the owner's other machines: they're the ones that get lost or stolen.
// Unknown counts as stationary only when the firmware says so; a machine
// with a battery and no answer counts as mobile.
//
// RATLINES_CHASSIS=mobile|stationary decides instead (firmware that
// reports nonsense; tests).
func MobileChassis() bool {
	switch os.Getenv("RATLINES_CHASSIS") {
	case "mobile":
		return true
	case "stationary":
		return false
	}
	raw, err := os.ReadFile("/sys/class/dmi/id/chassis_type")
	if err == nil {
		switch strings.TrimSpace(string(raw)) {
		case "8", "9", "10", "11", "14", "30", "31", "32":
			// portable, laptop, notebook, hand held, sub notebook,
			// tablet, convertible, detachable
			return true
		case "3", "4", "5", "6", "7", "13", "15", "16", "17", "23", "24", "25", "28", "29", "35", "36":
			// desktops, towers, all-in-one, servers, rack, mini PCs
			return false
		}
	}
	bats, _ := os.ReadDir("/sys/class/power_supply")
	for _, b := range bats {
		if t, err := os.ReadFile("/sys/class/power_supply/" + b.Name() + "/type"); err == nil && strings.TrimSpace(string(t)) == "Battery" {
			if s, err := os.ReadFile("/sys/class/power_supply/" + b.Name() + "/scope"); err == nil && strings.TrimSpace(string(s)) == "Device" {
				continue // a mouse's or pad's battery
			}
			return true
		}
	}
	return false
}
