package main

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/I232826/Ratlines/pkg/agent"
	"github.com/I232826/Ratlines/pkg/agentapi"
)

const inventoryUsage = `usage: ratlines-agent [-state-dir DIR | -control-socket PATH] -inventory COMMAND
  list [WORDS...]                    the network's things (those with all the words)
  add NAME [key=value...]            enter a thing; keys: kind whose where status lent_to notes machine
  set ID key=value...                change one of yours
  rm ID                              take one of yours off the list
status is "in use", "spare", "lent" or "broken".`

// runInventory talks to the running agent's control API.
func runInventory(socket string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", inventoryUsage)
	}
	c := agentapi.Client(socket)
	list := func() ([]agent.InventoryItem, error) {
		var l []agent.InventoryItem
		return l, call(c, "GET", "/inventory", nil, &l)
	}
	fields := func(it *agent.InventoryItem, kvs []string) error {
		for _, kv := range kvs {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				return fmt.Errorf("%q isn't key=value\n%s", kv, inventoryUsage)
			}
			f := map[string]*string{"name": &it.Name, "kind": &it.Kind, "whose": &it.Whose, "where": &it.Where, "status": &it.Status,
				"lent_to": &it.LentTo, "notes": &it.Notes, "machine": &it.Machine}[k]
			if f == nil {
				return fmt.Errorf("no key %q\n%s", k, inventoryUsage)
			}
			*f = v
		}
		return nil
	}
	switch {
	case args[0] == "list":
		l, err := list()
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tWHAT\tKIND\tWHOSE\tWHERE\tSTATUS\tBY")
		for _, it := range l {
			line := strings.Join([]string{it.ID, it.Name, it.Kind, it.Whose, it.Where, it.Status, it.LentTo, it.Notes, it.Machine}, " ")
			match := true
			for _, w := range args[1:] {
				match = match && strings.Contains(strings.ToLower(line), strings.ToLower(w))
			}
			if !match {
				continue
			}
			status := it.Status
			if it.LentTo != "" {
				status += " to " + it.LentTo
			}
			by := strings.SplitN(it.By, " #", 2)[0]
			if it.Mine {
				by = "you"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", it.ID, it.Name, it.Kind, it.Whose, it.Where, status, by)
		}
		return tw.Flush()
	case args[0] == "add" && len(args) >= 2:
		it := agent.InventoryItem{Name: args[1]}
		if err := fields(&it, args[2:]); err != nil {
			return err
		}
		var out map[string]string
		if err := call(c, "POST", "/inventory", it, &out); err != nil {
			return err
		}
		fmt.Println(out["id"])
		return nil
	case args[0] == "set" && len(args) >= 3:
		l, err := list()
		if err != nil {
			return err
		}
		for _, it := range l {
			if it.ID == args[1] && it.Mine {
				if err := fields(&it, args[2:]); err != nil {
					return err
				}
				return call(c, "POST", "/inventory", it, nil)
			}
		}
		return fmt.Errorf("you have no thing %s in the inventory", args[1])
	case args[0] == "rm" && len(args) == 2:
		return call(c, "DELETE", "/inventory/"+url.PathEscape(args[1]), nil, nil)
	}
	return fmt.Errorf("%s", inventoryUsage)
}
