//go:build !linux

package netmark

func setMark(int, int) error { return nil }
