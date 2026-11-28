package coord

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/I232826/Ratlines/pkg/roles"
)

// testNetwork uses the default policy: server 15m quarantine, desktop
// 72h, mobile 7d, guest 24h hard revoke.
func TestDeadMansSwitchActsPerRole(t *testing.T) {
	srv := NewServer(testNetwork(), "", "")
	now := time.Now()
	srv.lastSeen["srv"] = now.Add(-20 * time.Minute)   // server, 15m grace: quarantine
	srv.lastSeen["pc"] = now.Add(-20 * time.Minute)    // desktop, 72h: fine
	srv.lastSeen["visitor"] = now.Add(-25 * time.Hour) // guest, 24h: hard revoke
	// phone has never checked in: its clock hasn't started.

	acted := srv.CheckDeadMansSwitch(now)
	got := map[string]roles.TimeoutAction{}
	for _, a := range acted {
		got[a.Name] = a.Action
	}
	want := map[string]roles.TimeoutAction{"srv": roles.ActionQuarantine, "visitor": roles.ActionHardRevoke}
	if len(got) != len(want) || got["srv"] != want["srv"] || got["visitor"] != want["visitor"] {
		t.Fatalf("acted on %v, want %v", got, want)
	}

	n := srv.Network()
	if !n.IsQuarantined("keySRV") || n.IsRevoked("keySRV") {
		t.Error("server should be quarantined, not revoked")
	}
	if !n.IsRevoked("keyGUEST") {
		t.Error("guest should be hard-revoked")
	}
	if again := srv.CheckDeadMansSwitch(now.Add(time.Minute)); len(again) != 0 {
		t.Errorf("acted again on already cut-off devices: %v", again)
	}
}

func TestQuarantinedDeviceIsCutOffButNotForgotten(t *testing.T) {
	srv := NewServer(testNetwork(), "", "")
	srv.Quarantine("keyPC", "test")

	for _, d := range FilterFor(srv.Network(), "srv").Devices {
		if d.Name == "pc" {
			t.Error("srv was still given the quarantined pc")
		}
	}
	own := FilterFor(srv.Network(), "pc")
	if len(own.Devices) != 1 || own.Devices[0].Name != "pc" || !own.IsQuarantined("keyPC") {
		t.Errorf("quarantined pc should learn only about itself and that it is quarantined: %+v", own.Devices)
	}
}

func TestRestoreRestartsTheClock(t *testing.T) {
	srv := NewServer(testNetwork(), "", "")
	srv.lastSeen["srv"] = time.Now().Add(-time.Hour)
	srv.CheckDeadMansSwitch(time.Now())
	if !srv.Network().IsQuarantined("keySRV") {
		t.Fatal("setup: srv should be quarantined")
	}
	if !srv.Restore("keySRV") {
		t.Fatal("restore reported no change")
	}
	if srv.Network().IsQuarantined("keySRV") {
		t.Fatal("still quarantined after restore")
	}
	if ls, _ := srv.LastSeen("srv"); time.Since(ls) < time.Minute {
		t.Error("restore faked a check-in: last seen must stay the real last check-in")
	}
	// Still offline, but just restored: must not bounce straight back.
	if acted := srv.CheckDeadMansSwitch(time.Now()); len(acted) != 0 {
		t.Errorf("re-quarantined immediately after restore: %v", acted)
	}
	if srv.Restore("keySRV") {
		t.Error("restoring a device that isn't quarantined reported a change")
	}
}

func TestRevocationsAndQuarantinesSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network.json")
	raw, _ := json.Marshal(testNetwork())
	os.WriteFile(path, raw, 0o644)

	srv := NewServer(testNetwork(), "", path)
	srv.Revoke("keyGUEST")
	srv.Quarantine("keyPHONE", "lost")

	var reloaded Network
	data, _ := os.ReadFile(path)
	if err := json.Unmarshal(data, &reloaded); err != nil {
		t.Fatal(err)
	}
	if !reloaded.IsRevoked("keyGUEST") || !reloaded.IsQuarantined("keyPHONE") {
		t.Errorf("state file after restart: revoked=%v quarantined=%v", reloaded.Revoked, reloaded.Quarantined)
	}
}

func TestQuarantinedDeviceComingBackStaysOut(t *testing.T) {
	an := newAuthNet(t)
	an.srv.Quarantine("keyPHONE", "stolen?")

	// It can check in (so an admin sees it's back)...
	wantStatus(t, "quarantined phone announces", an.as("phone", "POST", "/v1/announce", map[string]any{"name": "phone", "listen_port": 51820}), http.StatusOK)
	if _, seen := an.srv.LastSeen("phone"); !seen {
		t.Error("the check-in wasn't recorded")
	}
	// ...but stays quarantined and holds no rights.
	if !an.srv.Network().IsQuarantined("keyPHONE") {
		t.Fatal("coming back online lifted the quarantine")
	}
	if rooms := an.roomNames("phone"); len(rooms) != 0 {
		t.Errorf("quarantined phone sees chat rooms: %v", rooms)
	}
	resp := an.as("phone", "GET", "/v1/network?device=phone", nil)
	var n Network
	json.NewDecoder(resp.Body).Decode(&n)
	if len(n.Devices) != 1 {
		t.Errorf("quarantined phone was given %d devices, want only itself", len(n.Devices))
	}

	wantStatus(t, "phone tries admin", an.as("phone", "POST", "/v1/admin/restore", map[string]string{"public_key": "keyPHONE"}), http.StatusUnauthorized)
	wantStatus(t, "admin restores", an.as("", "POST", "/v1/admin/restore", map[string]string{"public_key": "keyPHONE"}), http.StatusOK)
	if len(an.roomNames("phone")) == 0 {
		t.Error("restored phone still sees no rooms")
	}
}

func TestPanicRevokesTheDeviceItself(t *testing.T) {
	an := newAuthNet(t)
	wantStatus(t, "admin token can't panic", an.as("", "POST", "/v1/panic", nil), http.StatusUnauthorized)
	wantStatus(t, "pc panics", an.as("pc", "POST", "/v1/panic", nil), http.StatusOK)
	if !an.srv.Network().IsRevoked("keyPC") {
		t.Fatal("pc not revoked after panic")
	}
	wantStatus(t, "revoked pc is locked out", an.as("pc", "GET", "/v1/network?device=pc", nil), http.StatusUnauthorized)
	if an.srv.Network().IsRevoked("keyPHONE") {
		t.Error("panic on pc revoked someone else too")
	}
}
