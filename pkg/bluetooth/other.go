//go:build !linux

package bluetooth

func openAdapter(string) (Radio, error) { return nil, ErrNoAdapter }
