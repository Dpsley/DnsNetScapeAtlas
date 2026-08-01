package main

import (
	"errors"
	"reflect"
	"testing"
)

func TestParseLinuxCPUInfo(t *testing.T) {
	data := `processor : 0
vendor_id : GenuineIntel
model name : Example CPU 3.20GHz

processor : 1
vendor_id : GenuineIntel
model name : Example CPU 3.20GHz
`
	model, logicalCPUs := parseLinuxCPUInfo(data)
	if model != "Example CPU 3.20GHz" {
		t.Fatalf("model = %q", model)
	}
	if logicalCPUs != 2 {
		t.Fatalf("logical CPUs = %d", logicalCPUs)
	}
}

func TestParseLinuxCPUInfoARMFallback(t *testing.T) {
	model, logicalCPUs := parseLinuxCPUInfo(`Processor : ARMv7 Processor rev 5 (v7l)
Hardware : BCM2835
processor : 0
processor : 1
`)
	if model != "ARMv7 Processor rev 5 (v7l)" {
		t.Fatalf("model = %q", model)
	}
	if logicalCPUs != 2 {
		t.Fatalf("logical CPUs = %d", logicalCPUs)
	}
}

func TestParseLinuxUptime(t *testing.T) {
	uptime, ok := parseLinuxUptime("12345.67 890.12\n")
	if !ok || uptime != 12345.67 {
		t.Fatalf("uptime = %v, ok = %v", uptime, ok)
	}
	for _, invalid := range []string{"", "-1 0", "NaN 0", "not-a-number"} {
		if _, ok := parseLinuxUptime(invalid); ok {
			t.Fatalf("expected %q to be rejected", invalid)
		}
	}
}

func TestParseLinuxLoadAverage(t *testing.T) {
	load1, load5, load15, ok := parseLinuxLoadAverage("0.12 1.25 2.50 1/100 42\n")
	if !ok || load1 != 0.12 || load5 != 1.25 || load15 != 2.50 {
		t.Fatalf("loads = %v/%v/%v, ok = %v", load1, load5, load15, ok)
	}
	for _, invalid := range []string{"", "1 2", "1 nope 3", "-1 2 3", "NaN 2 3"} {
		if _, _, _, ok := parseLinuxLoadAverage(invalid); ok {
			t.Fatalf("expected %q to be rejected", invalid)
		}
	}
}

func TestParseLinuxLinkSpeedBPS(t *testing.T) {
	tests := map[string]int64{
		"1000\n":              1_000_000_000,
		"1":                   1_000_000,
		"-1\n":                0,
		"unknown":             0,
		"9223372036854775807": 0,
	}
	for input, expected := range tests {
		if actual := parseLinuxLinkSpeedBPS(input); actual != expected {
			t.Fatalf("parseLinuxLinkSpeedBPS(%q) = %d, want %d", input, actual, expected)
		}
	}
}

func TestCollectLinuxInterfaceLinksIsPartialAndSafe(t *testing.T) {
	interfaces := []NetworkInterfaceSnapshot{
		{Name: "eth0", Flags: "up|broadcast|multicast"},
		{Name: "eth1", Flags: "broadcast|multicast"},
		{Name: "../escape", Flags: "up"},
		{Name: "eth0", Flags: "up"},
	}
	files := map[string]string{
		"/sys/class/net/eth0/operstate": "dormant\n",
		"/sys/class/net/eth0/speed":     "2500\n",
		"/sys/class/net/eth1/operstate": "down\n",
	}
	readFile := func(name string) ([]byte, error) {
		value, ok := files[name]
		if !ok {
			return nil, errors.New("unavailable")
		}
		return []byte(value), nil
	}

	actual := collectLinuxInterfaceLinks(interfaces, readFile)
	expected := []InterfaceLinkSnapshot{
		{Interface: "eth0", LinkState: "dormant", SpeedBPS: 2_500_000_000},
		{Interface: "eth1", LinkState: "down"},
		{Interface: "../escape", LinkState: "up"},
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Fatalf("links = %#v, want %#v", actual, expected)
	}
}

func TestDetectVirtualizationHint(t *testing.T) {
	tests := []struct {
		vendor  string
		product string
		want    string
	}{
		{"QEMU", "Standard PC (Q35 + ICH9, 2009)", "kvm"},
		{"Microsoft Corporation", "Virtual Machine", "hyper-v"},
		{"VMware, Inc.", "VMware Virtual Platform", "vmware"},
		{"Amazon EC2", "m6i.large", "amazon-ec2"},
		{"Dell Inc.", "PowerEdge R740", ""},
	}
	for _, test := range tests {
		if actual := detectVirtualizationHint(test.vendor, test.product); actual != test.want {
			t.Fatalf("detectVirtualizationHint(%q, %q) = %q, want %q", test.vendor, test.product, actual, test.want)
		}
	}
}

func TestDetectContainerHint(t *testing.T) {
	tests := map[string]string{
		"0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-deadbeef.scope": "kubernetes",
		"12:memory:/docker/0123456789":                                              "docker",
		"0::/machine.slice/libpod-deadbeef.scope":                                   "podman",
		"0::/lxc.payload.demo":                                                      "lxc",
		"0::/user.slice/user-1000.slice/session-1.scope":                            "",
	}
	for input, expected := range tests {
		if actual := detectContainerHint(input); actual != expected {
			t.Fatalf("detectContainerHint(%q) = %q, want %q", input, actual, expected)
		}
	}
}

func TestDetectContainerHintUsesCgroupV2MarkersAndEnvironment(t *testing.T) {
	if got := detectContainerHintFromEvidence("0::/\n", "podman", false, false); got != "podman" {
		t.Fatalf("container environment hint = %q", got)
	}
	if got := detectContainerHintFromEvidence("0::/\n", "", true, false); got != "docker" {
		t.Fatalf("/.dockerenv hint = %q", got)
	}
	if got := detectContainerHintFromEvidence("0::/\n", "", false, true); got != "container" {
		t.Fatalf("/run/.containerenv hint = %q", got)
	}
	if got := detectContainerHintFromEvidence("0::/kubepods.slice/demo\n", "docker", true, true); got != "kubernetes" {
		t.Fatalf("specific cgroup hint lost precedence: %q", got)
	}
}

func TestParseWindowsExtendedSystemJSON(t *testing.T) {
	interfaces := []NetworkInterfaceSnapshot{
		{Name: "Ethernet", Flags: "up|broadcast"},
		{Name: "Backup", Flags: "broadcast"},
	}
	input := "\ufeff" + `{
  "CPUModel": "Example Xeon",
  "LogicalCPUs": 8,
  "UptimeSeconds": 4567.5,
  "Manufacturer": "Microsoft Corporation",
  "Model": "Virtual Machine",
  "HypervisorPresent": true,
  "ContainerHint": "",
  "NetworkInterfaces": [
    {"Interface": "ethernet", "LinkState": "UP", "SpeedBPS": 1000000000},
    {"Interface": "Unused", "LinkState": "down", "SpeedBPS": 100000000}
  ]
}`
	snapshot := parseWindowsExtendedSystemJSON(input, interfaces, 2)
	if snapshot.CPUModel != "Example Xeon" || snapshot.LogicalCPUs != 8 || snapshot.UptimeSeconds != 4567.5 {
		t.Fatalf("unexpected system fields: %#v", snapshot)
	}
	if snapshot.VirtualizationHint != "hyper-v" {
		t.Fatalf("virtualization hint = %q", snapshot.VirtualizationHint)
	}
	expectedLinks := []InterfaceLinkSnapshot{
		{Interface: "Ethernet", LinkState: "up", SpeedBPS: 1_000_000_000},
		{Interface: "Backup", LinkState: "down"},
	}
	if !reflect.DeepEqual(snapshot.Interfaces, expectedLinks) {
		t.Fatalf("links = %#v, want %#v", snapshot.Interfaces, expectedLinks)
	}
}

func TestParseWindowsExtendedSystemJSONFallsBackOnInvalidInput(t *testing.T) {
	interfaces := []NetworkInterfaceSnapshot{{Name: "Ethernet", Flags: "up"}}
	snapshot := parseWindowsExtendedSystemJSON("not-json", interfaces, 4)
	if snapshot.LogicalCPUs != 4 {
		t.Fatalf("logical CPUs = %d", snapshot.LogicalCPUs)
	}
	expected := []InterfaceLinkSnapshot{{Interface: "Ethernet", LinkState: "up"}}
	if !reflect.DeepEqual(snapshot.Interfaces, expected) {
		t.Fatalf("interfaces = %#v, want %#v", snapshot.Interfaces, expected)
	}
}

func TestMergeWindowsInterfaceLinksWithoutRequestedInterfacesIsSorted(t *testing.T) {
	actual := mergeWindowsInterfaceLinks(nil, []InterfaceLinkSnapshot{
		{Interface: "Wi-Fi", LinkState: "up", SpeedBPS: 866_000_000},
		{Interface: "ethernet", LinkState: "down"},
	})
	expected := []InterfaceLinkSnapshot{
		{Interface: "ethernet", LinkState: "down"},
		{Interface: "Wi-Fi", LinkState: "up", SpeedBPS: 866_000_000},
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Fatalf("links = %#v, want %#v", actual, expected)
	}
}
