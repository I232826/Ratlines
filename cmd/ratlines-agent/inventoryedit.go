package main

import (
	"bufio"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/I232826/Ratlines/pkg/agent"
)

// The sheet in an editor: what it says goes back into the entry. Lines
// starting with "#" are left out.

// inventoryLabels are the sheet's "Label: value" lines and their keys.
var inventoryLabels = []struct{ label, key string }{
	{"Name", "name"}, {"Model", "model"}, {"Model number", "model_no"}, {"Kind", "kind"}, {"Condition", "condition"},
	{"CPU", "cpu"}, {"RAM / storage", "memory"}, {"Battery", "battery"},
	{"Faults", "faults"}, {"Outside", "outside"},
	{"System", "system"}, {"Root / bootloader", "root"}, {"Linux", "linux"},
	{"Now", "use_now"}, {"Planned", "use_next"},
	{"Whose", "whose"}, {"Where", "where"}, {"Status", "status"}, {"Lent to", "lent_to"}, {"Ratlines machine", "machine"},
}

const notesHeading = "Notes / how-to:"

// inventoryText is it as a sheet to edit.
func inventoryText(it agent.InventoryItem, whose string) string {
	f := inventoryFields(&it)
	v := func(k string) string {
		if k == "whose" {
			return whose
		}
		return *f[k]
	}
	var b strings.Builder
	b.WriteString("# One thing in the inventory. Fill in what you know, leave the rest empty.\n# Lines starting with # are left out. Save and close to keep it; empty the file to cancel.\n\n")
	for _, k := range []string{"name", "model", "model_no"} {
		fmt.Fprintf(&b, "%s: %s\n", label(k), v(k))
	}
	fmt.Fprintf(&b, "%s: %s\n# phone, laptop, tablet, desktop or other\n", label("kind"), v("kind"))
	fmt.Fprintf(&b, "%s: %s\n# working, partly, in repair, broken or parts only\n", label("condition"), v("condition"))
	section := func(title string, keys ...string) {
		fmt.Fprintf(&b, "\n%s\n", title)
		for _, k := range keys {
			fmt.Fprintf(&b, "* %s: %s\n", label(k), v(k))
		}
	}
	section("Hardware", "cpu", "memory", "battery")
	section("Condition", "faults", "outside")
	section("Software", "system", "root", "linux")
	section("Use", "use_now", "use_next")
	b.WriteString("\nTasks (most important first)\n")
	for i, t := range it.Tasks {
		fmt.Fprintf(&b, "%d. %s\n", i+1, t)
	}
	fmt.Fprintf(&b, "%d.\n", len(it.Tasks)+1)
	section("Where it is", "whose", "where", "status", "lent_to", "machine")
	b.WriteString("# Whose: someone in the network by their name, or anyone else. Status: in use, spare or lent.\n")
	fmt.Fprintf(&b, "\n%s\n%s\n", notesHeading, it.Notes)
	return b.String()
}

func label(key string) string {
	for _, l := range inventoryLabels {
		if l.key == key {
			return l.label
		}
	}
	return key
}

// words keeps letters, digits and spaces: "🟢 Working" is "working".
func words(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == ' ' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return -1
	}, s)
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// parseInventoryText reads a sheet back into it; whose is the "Whose" line.
func parseInventoryText(text string, it *agent.InventoryItem) (whose string, err error) {
	f := inventoryFields(it)
	it.Tasks = nil
	var notes []string
	inNotes := false
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			continue
		}
		if inNotes {
			notes = append(notes, line)
			continue
		}
		t := strings.TrimSpace(line)
		switch {
		case t == "":
			continue
		case strings.HasPrefix(t, notesHeading):
			inNotes = true
			if rest := strings.TrimSpace(strings.TrimPrefix(t, notesHeading)); rest != "" {
				notes = append(notes, rest)
			}
			continue
		}
		if num, rest, ok := strings.Cut(t, "."); ok {
			if _, err := strconv.Atoi(num); err == nil {
				if rest = strings.TrimSpace(rest); rest != "" {
					it.Tasks = append(it.Tasks, rest)
				}
				continue
			}
		}
		k, v, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(t, "*")), ":")
		if !ok {
			if slices.Contains([]string{"Hardware", "Condition", "Software", "Use", "Where it is"}, t) || strings.HasPrefix(t, "Tasks") {
				continue
			}
			return "", fmt.Errorf("line %d isn't \"Label: value\": %s", n, t)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		i := slices.IndexFunc(inventoryLabels, func(l struct{ label, key string }) bool { return strings.EqualFold(l.label, k) })
		if i < 0 {
			return "", fmt.Errorf("line %d: no %q on the sheet", n, k)
		}
		key := inventoryLabels[i].key
		switch key {
		case "whose":
			whose = v
			continue
		case "kind", "condition", "status":
			v = words(v)
		}
		*f[key] = v
	}
	it.Notes = strings.TrimSpace(strings.Join(notes, "\n"))
	return whose, sc.Err()
}

// editInventory opens it in the editor until it reads, then saves it.
func editInventory(c *http.Client, it agent.InventoryItem) error {
	var off struct {
		Names map[string]string `json:"names"`
		Me    string            `json:"me"`
	}
	_ = call(c, "GET", "/offers", nil, &off)
	name := func(id string) string { return strings.SplitN(off.Names[id], " #", 2)[0] }
	whose := it.Whose
	switch {
	case it.ID == "":
		whose = name(off.Me)
	case it.WhoseID != "" && name(it.WhoseID) != "":
		whose = name(it.WhoseID)
	}
	editor := os.Getenv("VISUAL")
	if editor == "" {
		editor = os.Getenv("EDITOR")
	}
	if editor == "" {
		for _, e := range []string{"nano", "vi"} {
			if _, err := exec.LookPath(e); err == nil {
				editor = e
				break
			}
		}
	}
	if editor == "" {
		return errors.New("no editor: set EDITOR")
	}
	tmp, err := os.CreateTemp("", "inventory-*.txt")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	text, problem := inventoryText(it, whose), ""
	for {
		if problem != "" {
			text = "# " + problem + "\n" + text
		}
		if err := os.WriteFile(tmp.Name(), []byte(text), 0o600); err != nil {
			return err
		}
		cmd := exec.Command("sh", "-c", editor+` "$1"`, "editor", tmp.Name())
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("the editor: %w", err)
		}
		raw, err := os.ReadFile(tmp.Name())
		if err != nil {
			return err
		}
		text = stripProblem(string(raw))
		if strings.TrimSpace(stripComments(text)) == "" {
			fmt.Println("Left as it was.")
			return nil
		}
		changed := it
		w, err := parseInventoryText(text, &changed)
		if err == nil {
			// Someone in the network by their name; anyone else as written.
			changed.Whose, changed.WhoseID = w, ""
			for id, n := range off.Names {
				if (strings.HasPrefix(id, "user:") || strings.HasPrefix(id, "login:")) && (strings.EqualFold(name(id), w) || strings.EqualFold(n, w)) {
					changed.Whose, changed.WhoseID = name(id), id
					break
				}
			}
			if strings.EqualFold(w, "you") || strings.EqualFold(w, "me") {
				changed.Whose, changed.WhoseID = name(off.Me), off.Me
			}
			var out map[string]string
			if err = call(c, "POST", "/inventory", changed, &out); err == nil {
				fmt.Println("Saved:", strings.TrimSpace(changed.Name+" "+changed.Model))
				return nil
			}
		}
		problem = "Not saved: " + err.Error()
		fmt.Fprintln(os.Stderr, problem)
		if !ask("Edit again? [Y/n] ") {
			return nil
		}
	}
}

func stripComments(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// stripProblem takes off the "# Not saved" line put on top before.
func stripProblem(s string) string {
	for strings.HasPrefix(s, "# Not saved: ") {
		_, s, _ = strings.Cut(s, "\n")
	}
	return s
}

func ask(q string) bool {
	fmt.Fprint(os.Stderr, q)
	a, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	a = strings.ToLower(strings.TrimSpace(a))
	return a == "" || a == "y" || a == "yes"
}
