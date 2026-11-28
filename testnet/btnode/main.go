// Command btnode is a decentralized Ratlines node without WireGuard, for
// testing Bluetooth gossip on real hardware as an ordinary user: it runs
// libp2p, gossip, chat and Bluetooth (an LE L2CAP listener on PSM 0xAB —
// no root needed; advertise with `bluetoothctl advertise on` if not
// root), and every 10 s prints what it knows.
//
//	btnode -state DIR -p2p-config FILE -name NAME [-bluetooth hci0] [-post TEXT]
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/I232826/ratlines/pkg/agent"
	"github.com/I232826/ratlines/pkg/chat"
	"github.com/I232826/ratlines/pkg/identity"
)

func main() {
	state := flag.String("state", "", "state dir (keys, device.cert)")
	conf := flag.String("p2p-config", "", "decentralized config (as for ratlines-agent)")
	name := flag.String("name", "", "this device's name")
	bt := flag.String("bluetooth", "hci0", "adapter")
	post := flag.String("post", "", "post this to the default room once connected")
	flag.Parse()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	id, err := identity.LoadOrCreate(*state)
	if err != nil {
		fail(err)
	}
	src, closeSrc, rt, err := agent.BuildSource(ctx, agent.SourceOptions{P2PConfig: *conf, Name: *name, StateDir: *state, Iface: "none", Bluetooth: *bt, ID: id}, logger)
	if err != nil {
		fail(err)
	}
	defer closeSrc()
	if rt == nil {
		fail(fmt.Errorf("not a decentralized config"))
	}
	posted := *post == ""
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		n, _ := src.Fetch(ctx)
		var devs []string
		for _, d := range n.Devices {
			devs = append(devs, d.Name)
		}
		sort.Strings(devs)
		line := "devices: " + strings.Join(devs, ", ")
		if b := rt.Bluetooth(); b != nil {
			for _, p := range b.Peers() {
				ls := "never"
				if !p.LastSync.IsZero() {
					ls = time.Since(p.LastSync).Round(time.Second).String() + " ago"
				}
				line += fmt.Sprintf(" | bt %s (%s): synced %s", p.Name, p.Addr, ls)
			}
		}
		if msgs, err := rt.Chat().Messages(ctx, chat.DefaultRoom); err == nil {
			line += fmt.Sprintf(" | chat: %d", len(msgs))
			for _, m := range msgs[max(0, len(msgs)-3):] {
				line += fmt.Sprintf(" [%s: %s]", m.Author, m.Body)
			}
		}
		fmt.Println(time.Now().Format("15:04:05"), line)
		if !posted && len(devs) > 1 {
			if err := rt.Chat().Post(ctx, chat.DefaultRoom, *post); err == nil {
				posted = true
			}
		}
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
