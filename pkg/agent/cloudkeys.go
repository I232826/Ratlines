package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/I232826/ratlines/pkg/vault"
)

// CloudKeys gives the owner's private cloud a new key when a device that
// had the old one is gone (lost, stolen, revoked): this device makes it,
// re-encrypts the file list with it, and the owner's other devices fetch
// it, sealed to each one's own key. A device that's cut off can't fetch
// anything, and the old key no longer finds the list.
type CloudKeys struct {
	Dir      string
	Siblings *Siblings
	ZK       *ZKAPI
	Logger   *slog.Logger
}

type sealedCloudKey struct {
	Version uint64 `json:"version"`
	Sealed  []byte `json:"sealed,omitempty"`
}

// Start answers the owner's other devices and fetches newer keys from them.
func (c *CloudKeys) Start(ctx context.Context) {
	c.Siblings.Answer("/v1/sibling/cloudkey/", c.give)
	go c.run(ctx)
}

// give hands the cloud key to another device of the owner, sealed to the
// seal key it names.
func (c *CloudKeys) give(_ string, pub string) any {
	k, err := vault.CloudKey(c.Dir)
	if err != nil {
		return sealedCloudKey{}
	}
	ver := vault.CloudVersion(c.Dir)
	raw, _ := json.Marshal(map[string]any{"key": hex.EncodeToString(k[:]), "version": ver})
	sealed, err := vault.SealBytes(raw, pub)
	if err != nil {
		return sealedCloudKey{}
	}
	return sealedCloudKey{Version: ver, Sealed: sealed}
}

func (c *CloudKeys) run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, err := vault.CloudKey(c.Dir); err != nil {
			continue // no identity here
		}
		seal, err := vault.LoadOrCreateSealKey(c.Dir)
		if err != nil {
			continue
		}
		c.Siblings.EachStationary(ctx, "/v1/sibling/cloudkey/"+seal.Public(), func(device string, raw json.RawMessage) {
			var s sealedCloudKey
			if json.Unmarshal(raw, &s) != nil || s.Version <= vault.CloudVersion(c.Dir) || len(s.Sealed) == 0 {
				return
			}
			plain, err := seal.OpenBytes(s.Sealed)
			if err != nil {
				return
			}
			var v struct {
				Key     string `json:"key"`
				Version uint64 `json:"version"`
			}
			b, err := hex.DecodeString(func() string { json.Unmarshal(plain, &v); return v.Key }())
			if err != nil || len(b) != 32 || v.Version != s.Version {
				return
			}
			var k [32]byte
			copy(k[:], b)
			if vault.SetCloudKey(c.Dir, &k, v.Version) == nil {
				if c.ZK != nil {
					c.ZK.SetKey(&k)
				}
				c.Logger.Info("a new cloud key, from another of your devices", "from", device)
			}
		})
	}
}

// Rotate makes a new cloud key here, re-encrypts the file list with it,
// and lets the owner's other devices fetch it.
func (c *CloudKeys) Rotate(ctx context.Context) error {
	if _, err := vault.CloudKey(c.Dir); err != nil {
		return errors.New("this device doesn't carry your identity")
	}
	var k [32]byte
	rand.Read(k[:])
	if c.ZK != nil {
		if err := c.ZK.Rekey(ctx, &k); err != nil && !strings.Contains(err.Error(), "no storage yet") {
			return err
		}
	}
	ver := max(uint64(time.Now().UnixNano()), vault.CloudVersion(c.Dir)+1)
	return vault.SetCloudKey(c.Dir, &k, ver)
}
