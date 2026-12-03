package main

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/I232826/Ratlines/pkg/agent"
	"github.com/I232826/Ratlines/pkg/agentapi"
)

const inventoryUsage = `usage: ratlines-agent [-state-dir DIR | -control-socket PATH] -inventory COMMAND
  list [WORDS...]                    the network's things (those with all the words)
  show ID                            one thing, the whole sheet
  add                                enter a thing: the sheet opens in your editor
  add NAME [key=value...]            enter a thing right away
  edit ID                            change one of yours in your editor
  set ID key=value...                change one of yours
  rm ID                              take one of yours off the list
keys: model model_no kind condition cpu memory battery faults outside system root linux
      use_now use_next tasks whose whose_id where status lent_to notes machine
kind is phone, laptop, tablet, desktop or other; condition working, partly,
"in repair", broken or "parts only"; status "in use", spare or lent;
tasks are separated by "|", the most important first.`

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
			if k == "tasks" {
				it.Tasks = strings.Split(v, "|")
				continue
			}
			f := inventoryFields(it)[k]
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
		fmt.Fprintln(tw, "ID\tWHAT\tKIND\tCONDITION\tWHOSE\tWHERE\tSTATUS\tBY")
		for _, it := range l {
			line := inventorySheet(it)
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
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", it.ID, strings.TrimSpace(it.Name+" "+it.Model), it.Kind, it.Condition, it.Whose, it.Where, status, by)
		}
		return tw.Flush()
	case args[0] == "show" && len(args) == 2:
		l, err := list()
		if err != nil {
			return err
		}
		for _, it := range l {
			if it.ID == args[1] {
				fmt.Print(inventorySheet(it))
				return nil
			}
		}
		return fmt.Errorf("no thing %s in the inventory", args[1])
	case args[0] == "add" && len(args) == 1:
		return editInventory(c, agent.InventoryItem{})
	case args[0] == "edit" && len(args) == 2:
		l, err := list()
		if err != nil {
			return err
		}
		for _, it := range l {
			if it.ID == args[1] && it.Mine {
				return editInventory(c, it)
			}
		}
		return fmt.Errorf("you have no thing %s in the inventory", args[1])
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

func inventoryFields(it *agent.InventoryItem) map[string]*string {
	return map[string]*string{"name": &it.Name, "model": &it.Model, "model_no": &it.ModelNo, "kind": &it.Kind, "condition": &it.Condition,
		"cpu": &it.CPU, "memory": &it.Memory, "battery": &it.Battery, "faults": &it.Faults, "outside": &it.Outside,
		"system": &it.System, "root": &it.Root, "linux": &it.Linux, "use_now": &it.UseNow, "use_next": &it.UseNext,
		"whose": &it.Whose, "whose_id": &it.WhoseID, "where": &it.Where, "status": &it.Status, "lent_to": &it.LentTo, "notes": &it.Notes, "machine": &it.Machine}
}

var (
	kindMarks      = map[string]string{"phone": "📱 Phone", "laptop": "💻 Laptop", "tablet": "📟 Tablet", "desktop": "🖥️ Desktop", "other": "🧰 Other"}
	conditionMarks = map[string]string{"working": "🟢 Working", "partly": "🟡 Partly", "in repair": "🟠 In repair", "broken": "🔴 Broken", "parts only": "⚫ Parts only"}
)

// inventorySheet is one thing as the sheet people keep by hand.
func inventorySheet(it agent.InventoryItem) string {
	var b strings.Builder
	line := func(parts ...string) string {
		out := []string{}
		for _, p := range parts {
			if p != "" {
				out = append(out, p)
			}
		}
		return strings.Join(out, " · ")
	}
	kind := kindMarks[it.Kind]
	if kind == "" {
		kind = it.Kind
	}
	fmt.Fprintf(&b, "%s\n", strings.Join(strings.Fields(it.Name+" "+it.Model+" "+it.ModelNo), " "))
	if l := line(kind, conditionMarks[it.Condition]); l != "" {
		fmt.Fprintf(&b, "%s\n", l)
	}
	section := func(title string, kv ...string) {
		have := false
		for i := 1; i < len(kv); i += 2 {
			have = have || kv[i] != ""
		}
		if !have {
			return
		}
		fmt.Fprintf(&b, "\n%s\n", title)
		for i := 0; i < len(kv); i += 2 {
			if kv[i+1] != "" {
				fmt.Fprintf(&b, "  * %s: %s\n", kv[i], kv[i+1])
			}
		}
	}
	section("Hardware", "CPU", it.CPU, "RAM / storage", it.Memory, "Battery", it.Battery)
	section("Condition", "Faults", it.Faults, "Outside", it.Outside)
	section("Software", "System", it.System, "Root / bootloader", it.Root, "Linux", it.Linux)
	section("Use", "Now", it.UseNow, "Planned", it.UseNext)
	if len(it.Tasks) > 0 {
		fmt.Fprintf(&b, "\nTasks (most important first)\n")
		for i, t := range it.Tasks {
			fmt.Fprintf(&b, "  %d. %s\n", i+1, t)
		}
	}
	status := it.Status
	if it.LentTo != "" {
		status += " to " + it.LentTo
	}
	section("Where", "Whose", it.Whose, "Where", it.Where, "Status", status, "Ratlines machine", it.Machine)
	if it.Notes != "" {
		fmt.Fprintf(&b, "\nNotes / how-to\n%s\n", it.Notes)
	}
	if it.Updated > 0 {
		fmt.Fprintf(&b, "\nUpdated: %s\n", time.UnixMilli(it.Updated).Format("2006-01-02"))
	}
	return b.String()
}
