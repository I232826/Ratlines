//go:build !linux

package presence

import "context"

// Watch reports nothing on this platform yet.
func Watch(ctx context.Context) *Watcher { return &Watcher{} }
