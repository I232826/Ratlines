package agent

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSpecs(t *testing.T) {
	dir := t.TempDir()
	put := func(p, v string) {
		p = filepath.Join(dir, p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The firmware's tables: a processor (socket), two sticks, an empty slot.
	stick := func(mb, speed int) []byte {
		b := make([]byte, 0x22)
		b[0], b[1], b[0x12] = 17, 0x22, 0x1A
		binary.LittleEndian.PutUint16(b[0x0C:], uint16(mb))
		binary.LittleEndian.PutUint16(b[0x15:], uint16(speed))
		return append(b, 0, 0)
	}
	cpu := make([]byte, 0x1A)
	cpu[0], cpu[1], cpu[4] = 4, 0x1A, 1
	dmi := append(append(cpu, "AM4\x00\x00"...), stick(8192, 3200)...)
	dmi = append(append(dmi, stick(8192, 3200)...), stick(0, 0)...)
	put("firmware/dmi/tables/DMI", string(dmi))
	put("class/dmi/id/board_name", "B550 TOMAHAWK\n")
	put("bus/pci/devices/0000:03:00.0/mem_info_vram_total", "8573157376\n")
	put("bus/pci/devices/0000:12:00.0/mem_info_vram_total", "536870912\n")
	put("block/nvme0n1/size", "1953525168")
	put("block/nvme0n1/device/device/max_link_speed", "16.0 GT/s PCIe")
	put("block/sda/size", "7814037168")
	put("block/sda/queue/rotational", "1")
	put("block/sdb/size", "7814037168")
	put("block/sdb/queue/rotational", "1")
	put("block/sdc/size", "60000000")
	put("block/sdc/removable", "1")
	put("block/zram0/size", "16000000")
	put("cpuinfo", "processor\t: 0\nmodel name\t: AMD Ryzen 5 5600 6-Core Processor\n")
	s := specSources{sys: dir, cpuinfo: filepath.Join(dir, "cpuinfo"), meminfo: filepath.Join(dir, "none"), nvidia: func() string { return "" },
		lspci: func() string {
			return `0000:03:00.0 "VGA compatible controller" "Advanced Micro Devices, Inc. [AMD/ATI]" "Navi 33 [Radeon RX 7600/7600 XT/7600M XT]" -rcf -p00 "Sapphire" "PULSE RX 7600"
0000:12:00.0 "VGA compatible controller" "Advanced Micro Devices, Inc. [AMD/ATI]" "Raphael" -rc6 -p00 "Maker" "Device d000"`
		}}
	// Each piece of hardware is a part of its own.
	want := []string{"Graphics card: RX 7600, 8 GB", "Processor: Ryzen 5 5600", "RAM: DDR4, 8 GB, 3200", "RAM: DDR4, 8 GB, 3200",
		"Disk: 1 TB NVMe SSD, PCIe 4", "Disk: 4 TB hard disk", "Disk: 4 TB hard disk", "Mainboard: AM4, B550 TOMAHAWK"}
	var all []string
	for _, p := range s.parts() {
		all = append(all, p.Kind+": "+p.Spec)
	}
	if strings.Join(all, " | ") != strings.Join(want, " | ") {
		t.Errorf("%q\nnot %q", all, want)
	}
	// Told less: nothing made up.
	put("meminfo", "MemTotal:       32451236 kB\n")
	s = specSources{sys: filepath.Join(dir, "nowhere"), cpuinfo: "", meminfo: filepath.Join(dir, "meminfo"), lspci: func() string { return "" },
		nvidia: func() string { return "NVIDIA GeForce RTX 3060 Ti, 8192\n" }}
	got := map[string]string{}
	for _, p := range s.parts() {
		got[p.Kind] = p.Spec
	}
	if len(got) != 2 || got["Graphics card"] != "RTX 3060 Ti, 8 GB" || got["RAM"] != "32 GB" {
		t.Error(got)
	}
}
