package playsession

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if args := os.Getenv("KEEP_TEST_ARGS"); args != "" {
		os.Exit(Keep([]string{"/bin/sh", "-c", args}))
	}
	os.Exit(m.Run())
}

// A launcher that hands off and exits (Steam setting itself up): the
// keeper stays until what it handed off to is done, and only then ends.
func TestKeepOutlivesTheHandOff(t *testing.T) {
	done := filepath.Join(t.TempDir(), "done")
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "KEEP_TEST_ARGS=(sleep 1; touch "+done+") & exit 0")
	start := time.Now()
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(done); err != nil {
		t.Fatal("the keeper ended before what the launcher handed off to")
	}
	if took := time.Since(start); took < 900*time.Millisecond || took > 10*time.Second {
		t.Fatalf("took %v", took)
	}
}

// It also ends when everything ends at once, with the launcher's status.
func TestKeepEndsWithTheLauncher(t *testing.T) {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "KEEP_TEST_ARGS=exit 3")
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 3 {
		t.Fatalf("exit: %v", err)
	}
}
