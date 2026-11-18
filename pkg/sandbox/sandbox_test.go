package sandbox

import (
	"slices"
	"strings"
	"testing"
)

func TestRunArgsLockDown(t *testing.T) {
	s := Spec{ID: "job-1", Image: "docker.io/library/alpine:3.20", Cmd: []string{"sh", "-c", "echo hi"},
		Env: map[string]string{"B": "2", "A": "1"}, GPU: true, DataDir: "/var/lib/ratlines/guests/x", Devices: []string{"/dev/input/event40"}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	a := RunArgs(s, []string{"/dev/dri/renderD128"})
	for _, must := range []string{"--userns=auto", "--network=none", "--cap-drop=all", "--security-opt=no-new-privileges", "--read-only",
		"--cpus=2", "--memory=2048m", "--pids-limit=512", "--device=/dev/dri/renderD128", "--device=/dev/input/event40",
		"--volume=/var/lib/ratlines/guests/x:/data:U,Z"} {
		if !slices.Contains(a, must) {
			t.Errorf("missing %s in %v", must, a)
		}
	}
	// The command comes after "--" and the image, and env is sorted.
	i := slices.Index(a, "--")
	if a[i+1] != s.Image || strings.Join(a[i+2:], " ") != "sh -c echo hi" {
		t.Fatalf("command: %v", a[i:])
	}
	if slices.Index(a, "--env=A=1") > slices.Index(a, "--env=B=2") {
		t.Fatal("env not sorted")
	}
	for _, bad := range []Spec{
		{ID: "x", Image: "--privileged"},
		{ID: "UPPER", Image: "a"},
		{ID: "x", Image: "a", Devices: []string{"/etc/shadow"}},
		{ID: "x", Image: "a", Devices: []string{"/dev/../etc/shadow"}},
		{ID: "x", Image: "a", DataDir: "/home/x:/etc"},
		{ID: "x", Image: "a", Env: map[string]string{"A=B": "c"}},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if (Spec{ID: "x", Image: "a"}).Validate() != nil {
		t.Error("rejected a plain spec")
	}
}
