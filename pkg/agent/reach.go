package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
)

// reachErr is what the owner reads when another machine didn't answer:
// its name, not the dial error's addresses and ports. Other errors keep
// their message, after the machine's name.
func reachErr(device string, err error) error {
	if err == nil {
		return nil
	}
	var oe *net.OpError
	var ne net.Error
	if errors.As(err, &oe) || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return fmt.Errorf("%s isn't reachable right now", device)
	}
	return fmt.Errorf("%s: %w", device, err)
}
