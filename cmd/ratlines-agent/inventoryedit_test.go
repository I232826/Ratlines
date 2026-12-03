package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/I232826/Ratlines/pkg/agent"
)

// The sheet reads back as it was written, edits and all.
func TestInventoryText(t *testing.T) {
	it := agent.InventoryItem{Name: "S4 Active", Model: "Galaxy S4 Active", ModelNo: "GT-I9295", Kind: "phone", Condition: "partly",
		CPU: "Snapdragon 600: 4 × 1.9 GHz", Memory: "2 GB / 16 GB", Battery: "worn", Faults: "camera", System: "Android 5.0.1",
		Root: "unlocked", UseNow: "spare", Tasks: []string{"new battery", "LineageOS"}, Where: "drawer", Status: "spare",
		Notes: "Download mode: vol down + home + power.\n\nKeep it charged."}
	text := inventoryText(it, "rafe")
	var back agent.InventoryItem
	whose, err := parseInventoryText(text, &back)
	if err != nil || whose != "rafe" || !reflect.DeepEqual(back, it) {
		t.Fatalf("%v %q\n%+v\n%+v", err, whose, back, it)
	}
	edited := strings.Replace(text, "Condition: partly", "Condition: 🟠 In repair", 1)
	edited = strings.Replace(edited, "3.\n", "3. case\n", 1)
	if _, err := parseInventoryText(edited, &back); err != nil || back.Condition != "in repair" || len(back.Tasks) != 3 {
		t.Fatal(err, back)
	}
	if _, err := parseInventoryText("Name: x\nColour: red\n", &back); err == nil || !strings.Contains(err.Error(), "Colour") {
		t.Fatal("an unknown label", err)
	}
}
