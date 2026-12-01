package playsession

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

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
	// A session's container is new each time: no launcher runs yet. Steam
	// finds its process number from last time (likely some other process
	// now) and would quit to hand over to "itself".
	if home, err := os.UserHomeDir(); err == nil {
		for _, f := range []string{".steam/steam.pid", ".steam/steam.pipe", ".steampid"} {
			os.Remove(filepath.Join(home, f))
		}
	}
	say := func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, time.Now().Format("2006/01/02 15:04:05 ")+"keep: "+format+"\n", a...)
	}
	cmd := exec.Command(app[0], app[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		say("%v", err)
		return 127
	}
	start := time.Now()
	say("started %v (pid %d)", app, cmd.Process.Pid)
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
			say("everything the launcher started has ended (after %v)", time.Since(start).Round(time.Second))
			return code
		}
		if pid == cmd.Process.Pid {
			code = ws.ExitStatus()
			sig := ""
			if ws.Signaled() {
				sig = ", by " + ws.Signal().String()
			}
			say("the launcher exited (status %d%s) after %v; staying while what it started runs",
				code, sig, time.Since(start).Round(time.Second))
		}
	}
}
