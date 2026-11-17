package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"ratlines/pkg/chat"
)

const chatUsage = `usage: ratlines-agent [-state-dir DIR] -chat COMMAND
  rooms                       list rooms this device can read
  read ROOM                   show a room's messages
  post ROOM TEXT...           post a message
  delete ROOM MESSAGE-ID      delete a message (needs chat_manage)
  room ROOM [DESCRIPTION]     create or update a room (needs admin)
The agent must be running in decentralized mode (-p2p-config).`

// runChat talks to the running agent's local chat API.
func runChat(stateDir string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", chatUsage)
	}
	c := chat.Client(chatSocketPath(stateDir))
	esc := url.PathEscape

	switch {
	case args[0] == "rooms" && len(args) == 1:
		var rooms []chat.Room
		if err := call(c, "GET", "/rooms", nil, &rooms); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		for _, r := range rooms {
			fmt.Fprintf(tw, "%s\t%d messages\t%s\n", r.Name, r.MessageCount, r.Config.Description)
		}
		return tw.Flush()

	case args[0] == "read" && len(args) == 2:
		var msgs []chat.Message
		if err := call(c, "GET", "/rooms/"+esc(args[1])+"/messages", nil, &msgs); err != nil {
			return err
		}
		for _, m := range msgs {
			fmt.Printf("%s  %-12s %s\n      id %s\n", m.SentAt.Local().Format(time.DateTime), m.Author, m.Body, m.ID)
		}
		return nil

	case args[0] == "post" && len(args) >= 3:
		var op chat.Op
		if err := call(c, "POST", "/rooms/"+esc(args[1])+"/messages", map[string]string{"body": strings.Join(args[2:], " ")}, &op); err != nil {
			return err
		}
		fmt.Println("posted", op.ID)
		return nil

	case args[0] == "delete" && len(args) == 3:
		return call(c, "DELETE", "/rooms/"+esc(args[1])+"/messages/"+args[2], nil, nil)

	case args[0] == "room" && (len(args) == 2 || len(args) == 3):
		cfg := chat.RoomConfig{}
		if len(args) == 3 {
			cfg.Description = args[2]
		}
		return call(c, "PUT", "/rooms/"+esc(args[1]), cfg, nil)
	}
	return fmt.Errorf("%s", chatUsage)
}

func call(c *http.Client, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, _ := json.Marshal(in)
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, "http://chat"+path, body)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("can't reach the agent's chat socket (is the agent running with -p2p-config?): %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%s", strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}
