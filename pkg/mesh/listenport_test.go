package mesh

import (
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestSameListenPort(t *testing.T) {
	p := 51820
	cfg := wgtypes.Config{ListenPort: &p}
	SameListenPort(&cfg, 0)
	if cfg.ListenPort == nil {
		t.Fatal("no socket yet: the port has to be set")
	}
	SameListenPort(&cfg, 4000)
	if cfg.ListenPort == nil {
		t.Fatal("another port: it has to be set")
	}
	SameListenPort(&cfg, 51820)
	if cfg.ListenPort != nil {
		t.Fatal("listening on it already: setting it again rebinds")
	}
	if uapiListenPort("private_key=00\nlisten_port=51820\npublic_key=ab\n") != 51820 || uapiListenPort("private_key=00\n") != 0 {
		t.Fatal("uapiListenPort")
	}
}
