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

	"github.com/I232826/Ratlines/pkg/agentapi"
)

const chatUsage = `usage: ratlines-agent [-state-dir DIR | -control-socket PATH] -chat COMMAND
  rooms                       list rooms this device can read
  read ROOM                   show a room's messages
  post ROOM TEXT...           post a message
  delete ROOM MESSAGE-ID      delete a message (needs chat_manage)
  room ROOM [DESCRIPTION]     create or update a room
Talks to the running agent (either mode).`

// runChat talks to the running agent's control API.
func runChat(socket string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", chatUsage)
	}
	c := agentapi.Client(socket)
	esc := url.PathEscape

	switch {
	case args[0] == "rooms" && len(args) == 1:
		var rooms []agentapi.Room
		if err := call(c, "GET", "/rooms", nil, &rooms); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		for _, r := range rooms {
			fmt.Fprintf(tw, "%s\t%d messages\t%s\n", r.Name, r.MessageCount, r.Description)
		}
		return tw.Flush()

	case args[0] == "read" && len(args) == 2:
		var msgs []agentapi.Message
		if err := call(c, "GET", "/rooms/"+esc(args[1])+"/messages", nil, &msgs); err != nil {
			return err
		}
		for _, m := range msgs {
			body := m.Body
			if m.Unreadable {
				body = "(encrypted with a key this device doesn't have)"
			}
			fmt.Printf("%s  %-12s %s\n      id %s\n", m.SentAt.Local().Format(time.DateTime), m.Author, body, m.ID)
		}
		return nil

	case args[0] == "post" && len(args) >= 3:
		if err := call(c, "POST", "/rooms/"+esc(args[1])+"/messages", map[string]string{"body": strings.Join(args[2:], " ")}, nil); err != nil {
			return err
		}
		fmt.Println("posted")
		return nil

	case args[0] == "delete" && len(args) == 3:
		return call(c, "DELETE", "/rooms/"+esc(args[1])+"/messages/"+args[2], nil, nil)

	case args[0] == "room" && (len(args) == 2 || len(args) == 3):
		desc := ""
		if len(args) == 3 {
			desc = args[2]
		}
		return call(c, "PUT", "/rooms/"+esc(args[1]), map[string]string{"description": desc}, nil)
	}
	return fmt.Errorf("%s", chatUsage)
}

func call(c *http.Client, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, _ := json.Marshal(in)
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, "http://agent"+path, body)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("can't reach the running agent's control socket: %w", err)
	}
	defer resp.Body.Close()
	if err := agentapi.ReadError(resp); err != nil {
		return err
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}
