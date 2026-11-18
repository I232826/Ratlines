// Command fakepodman is a setuid wrapper for testnet/fake-podman (tests
// only): the test hosts can't make unprivileged user namespaces (Ubuntu's
// AppArmor restriction reaches into containers), which real Podman's own
// AppArmor profile allows. So the stand-in runs as root.
package main

import (
	"os"
	"syscall"
)

func main() {
	if err := syscall.Setgid(0); err != nil {
		os.Exit(111)
	}
	if err := syscall.Setuid(0); err != nil {
		os.Exit(111)
	}
	args := append([]string{"/bin/sh", "/usr/local/lib/fake-podman.sh"}, os.Args[1:]...)
	err := syscall.Exec("/bin/sh", args, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"})
	os.Stderr.WriteString(err.Error() + "\n")
	os.Exit(111)
}
