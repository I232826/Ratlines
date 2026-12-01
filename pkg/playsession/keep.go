package playsession

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

// Keep runs the game's launcher for gamescope ("ratlines-play --keep --
// app…"): gamescope ends the session as soon as its first program exits,
// and launchers hand off or restart themselves (Steam sets itself up,
// then starts anew; after an update it restarts). Keep is the subreaper
// of everything the launcher starts, so those stay its children, and it
// exits only when the last of them has. It also notes the game's X
// display for input (xEnvFile).
func Keep(app []string) int {
	if len(app) == 0 {
		fmt.Fprintln(os.Stderr, "ratlines-play --keep: nothing to run")
		return 2
	}
	os.WriteFile(xEnvFile+".new", []byte(os.Getenv("DISPLAY")+"\n"+os.Getenv("XAUTHORITY")+"\n"), 0o600)
	os.Rename(xEnvFile+".new", xEnvFile)
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		log.Printf("keep: %v (the session ends with the launcher's first process)", err)
	}
	cmd := exec.Command(app[0], app[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "ratlines-play --keep:", err)
		return 127
	}
	// The session ending (gamescope stopping us): go; the session's
	// container ends what's left.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		<-sig
		os.Exit(0)
	}()
	code := 0
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, 0, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil { // ECHILD: nobody left
			return code
		}
		if pid == cmd.Process.Pid {
			code = ws.ExitStatus()
		}
	}
}
