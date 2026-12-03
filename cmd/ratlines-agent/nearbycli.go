package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/agent"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/pair"
)

// runNearby is the new machine's side of being added nearby: it
// announces itself on the local network, shows the check once one of the
// owner's devices answers, and takes the pairing code when the owner said
// both screens match. asJSON: one line per event, for the app
// ({"state": …}, {"check": …, "from": …}, {"code": …}); else it sets the
// machine up itself.
func runNearby(name string, asJSON bool) error {
	if name == "" {
		h, _ := os.Hostname()
		name = strings.ToLower(strings.SplitN(h, ".", 2)[0])
	}
	say := func(v map[string]string) {
		if asJSON {
			raw, _ := json.Marshal(v)
			fmt.Println(string(raw))
			return
		}
		switch {
		case v["check"] != "":
			fmt.Printf("\n%s answered. Check that it shows the same:\n\n    %s\n\nthen confirm there.\n", v["from"], v["check"])
		case v["state"] != "":
			fmt.Println(v["state"])
		}
	}
	key := pair.NewNearbyKey()
	ann := pair.Announce{ID: agent.NearbyID(), Name: name, Key: key.Public(), Mobile: agent.MobileChassis()}
	pc, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return err
	}
	defer pc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	go func() { <-ctx.Done(); pc.Close() }()
	msg := pair.Message("announce", ann)
	go func() {
		for ctx.Err() == nil {
			for _, a := range p2p.Broadcasts(pair.NearbyPort) {
				pc.WriteTo(msg, a)
			}
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
		}
	}()
	say(map[string]string{"state": fmt.Sprintf("%s is waiting to be added: open Ratlines on one of your devices nearby.", name)})
	var theirs []byte
	buf := make([]byte, 4096)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return errors.New("nobody added it in 10 minutes")
		}
		kind, body := pair.ReadMessage(buf[:n])
		switch kind {
		case "hello":
			var h pair.Hello
			if json.Unmarshal(body, &h) != nil || h.ID != ann.ID || len(h.Key) != 32 {
				continue
			}
			theirs = h.Key
			say(map[string]string{"check": key.Check(theirs), "from": h.From})
		case "code":
			var s pair.Sealed
			if json.Unmarshal(body, &s) != nil || s.ID != ann.ID || theirs == nil {
				continue
			}
			code, err := key.OpenFrom(theirs, s.Box)
			if err != nil {
				continue
			}
			cancel()
			if asJSON {
				say(map[string]string{"code": code, "name": name})
				return nil
			}
			say(map[string]string{"state": "Confirmed: setting it up…"})
			if os.Geteuid() != 0 && packaged() {
				if c := asRoot([]string{os.Args[0], "-setup", "join", "-name", name, code}); c != 0 {
					os.Exit(c)
				}
				return nil
			}
			return runSetup("join", code, name, "", "", "", "")
		}
	}
}
