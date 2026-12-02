//go:build !linux

package agent

type keyOpen struct{ what, uid string }
type keyWatch struct{}

func (c *CoOwn) keyOpens() []keyOpen { return nil }
func accountName(string) string      { return "" }
