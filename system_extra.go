package main

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// ExtendedSystemSnapshot contains read-only host facts that are not part of the
// base SystemSnapshot. Load values are pointers so an unavailable load average
// is distinguishable from a valid zero value.
type ExtendedSystemSnapshot struct {
	CPUModel           string                  `json:"cpu_model,omitempty"`
	LogicalCPUs        int                     `json:"logical_cpus"`
	UptimeSeconds      float64                 `json:"uptime_seconds,omitempty"`
	Load1              *float64                `json:"load_1,omitempty"`
	Load5              *float64                `json:"load_5,omitempty"`
	Load15             *float64                `json:"load_15,omitempty"`
	VirtualizationHint string                  `json:"virtualization_hint,omitempty"`
	ContainerHint      string                  `json:"container_hint,omitempty"`
	Interfaces         []InterfaceLinkSnapshot `json:"interfaces,omitempty"`
}

// InterfaceLinkSnapshot is an operating-system observation of a network link.
// SpeedBPS is zero when the driver or operating system does not expose it.
type InterfaceLinkSnapshot struct {
	Interface string `json:"interface"`
	LinkState string `json:"link_state"`
	SpeedBPS  int64  `json:"speed_bps,omitempty"`
}

type windowsExtendedSystemInfo struct {
	CPUModel          string                    `json:"CPUModel"`
	LogicalCPUs       int                       `json:"LogicalCPUs"`
	UptimeSeconds     float64                   `json:"UptimeSeconds"`
	Manufacturer      string                    `json:"Manufacturer"`
	Model             string                    `json:"Model"`
	HypervisorPresent bool                      `json:"HypervisorPresent"`
	ContainerHint     string                    `json:"ContainerHint"`
	NetworkInterfaces []windowsInterfaceLinkRow `json:"NetworkInterfaces"`
}

type windowsInterfaceLinkRow struct {
	Interface string `json:"Interface"`
	LinkState string `json:"LinkState"`
	SpeedBPS  int64  `json:"SpeedBPS"`
}

// collectExtendedSystemSnapshot performs only local, read-only inspection. Each
// source is optional: failure to read one source leaves the other facts intact.
func collectExtendedSystemSnapshot(interfaces []NetworkInterfaceSnapshot) ExtendedSystemSnapshot {
	switch runtime.GOOS {
	case "linux":
		return collectLinuxExtendedSystemSnapshot(interfaces)
	case "windows":
		return collectWindowsExtendedSystemSnapshot(interfaces)
	default:
		return ExtendedSystemSnapshot{
			LogicalCPUs: runtime.NumCPU(),
			Interfaces:  defaultInterfaceLinks(interfaces),
		}
	}
}

func collectLinuxExtendedSystemSnapshot(interfaces []NetworkInterfaceSnapshot) ExtendedSystemSnapshot {
	snapshot := ExtendedSystemSnapshot{
		LogicalCPUs: runtime.NumCPU(),
		Interfaces:  collectLinuxInterfaceLinks(interfaces, os.ReadFile),
	}

	if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		model, logicalCPUs := parseLinuxCPUInfo(string(data))
		snapshot.CPUModel = model
		if logicalCPUs > 0 {
			snapshot.LogicalCPUs = logicalCPUs
		}
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		if uptime, ok := parseLinuxUptime(string(data)); ok {
			snapshot.UptimeSeconds = uptime
		}
	}
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		if load1, load5, load15, ok := parseLinuxLoadAverage(string(data)); ok {
			snapshot.Load1 = float64Pointer(load1)
			snapshot.Load5 = float64Pointer(load5)
			snapshot.Load15 = float64Pointer(load15)
		}
	}

	var vendor, product string
	if data, err := os.ReadFile("/sys/class/dmi/id/sys_vendor"); err == nil {
		vendor = strings.TrimSpace(string(data))
	}
	if data, err := os.ReadFile("/sys/class/dmi/id/product_name"); err == nil {
		product = strings.TrimSpace(string(data))
	}
	snapshot.VirtualizationHint = detectVirtualizationHint(vendor, product)

	var cgroup string
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		cgroup = string(data)
	}
	_, dockerMarkerErr := os.Stat("/.dockerenv")
	_, containerMarkerErr := os.Stat("/run/.containerenv")
	snapshot.ContainerHint = detectContainerHintFromEvidence(
		cgroup,
		os.Getenv("container"),
		dockerMarkerErr == nil,
		containerMarkerErr == nil,
	)
	return snapshot
}

func detectContainerHintFromEvidence(cgroup, environment string, dockerMarker, containerMarker bool) string {
	if hint := detectContainerHint(cgroup); hint != "" {
		return hint
	}
	switch value := strings.ToLower(strings.TrimSpace(environment)); {
	case strings.Contains(value, "podman"):
		return "podman"
	case strings.Contains(value, "docker"):
		return "docker"
	case strings.Contains(value, "lxc"):
		return "lxc"
	case value != "":
		return value
	case dockerMarker:
		return "docker"
	case containerMarker:
		return "container"
	default:
		return ""
	}
}

func collectWindowsExtendedSystemSnapshot(interfaces []NetworkInterfaceSnapshot) ExtendedSystemSnapshot {
	snapshot := ExtendedSystemSnapshot{
		LogicalCPUs: runtime.NumCPU(),
		Interfaces:  defaultInterfaceLinks(interfaces),
	}
	out, err := windowsPowerShell(`
$processors = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue)
$operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
$computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
$logicalProcessors = [int](($processors | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum)
$cpuModel = [string](($processors | ForEach-Object { [string]$_.Name } | Sort-Object -Unique) -join '; ')
$uptimeSeconds = 0
if ($null -ne $operatingSystem -and $null -ne $operatingSystem.LastBootUpTime) {
  $uptimeSeconds = [math]::Max(0, ((Get-Date) - $operatingSystem.LastBootUpTime).TotalSeconds)
}
$networkInterfaces = @(Get-CimInstance -ClassName Win32_NetworkAdapter -ErrorAction SilentlyContinue |
  Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.NetConnectionID) } |
  ForEach-Object {
    $linkState = switch ([int]$_.NetConnectionStatus) {
      2 { 'up'; break }
      0 { 'down'; break }
      7 { 'down'; break }
      default { 'unknown' }
    }
    [PSCustomObject]@{
      Interface = [string]$_.NetConnectionID
      LinkState = $linkState
      SpeedBPS = if ($null -eq $_.Speed) { [Int64]0 } else { [Int64]$_.Speed }
    }
  })
$containerHint = if (-not [string]::IsNullOrWhiteSpace($env:CONTAINER_SANDBOX_MOUNT_POINT)) {
  'windows-container'
} else {
  ''
}
[PSCustomObject]@{
  CPUModel = $cpuModel
  LogicalCPUs = $logicalProcessors
  UptimeSeconds = [double]$uptimeSeconds
  Manufacturer = if ($null -eq $computerSystem) { '' } else { [string]$computerSystem.Manufacturer }
  Model = if ($null -eq $computerSystem) { '' } else { [string]$computerSystem.Model }
  HypervisorPresent = if ($null -eq $computerSystem) { $false } else { [bool]$computerSystem.HypervisorPresent }
  ContainerHint = $containerHint
  NetworkInterfaces = $networkInterfaces
} | ConvertTo-Json -Depth 4 -Compress
`)
	if err != nil {
		return snapshot
	}
	return parseWindowsExtendedSystemJSON(out, interfaces, runtime.NumCPU())
}

func parseLinuxCPUInfo(data string) (string, int) {
	modelName := ""
	hardwareName := ""
	processorName := ""
	processorIDs := make(map[int]struct{})

	for _, line := range strings.Split(data, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		switch key {
		case "model name":
			if modelName == "" {
				modelName = value
			}
		case "hardware":
			if hardwareName == "" {
				hardwareName = value
			}
		case "processor":
			if id, err := strconv.Atoi(value); err == nil && id >= 0 {
				processorIDs[id] = struct{}{}
			} else if processorName == "" {
				processorName = value
			}
		}
	}
	return fallback(modelName, fallback(processorName, hardwareName)), len(processorIDs)
}

func parseLinuxUptime(data string) (float64, bool) {
	fields := strings.Fields(data)
	if len(fields) == 0 {
		return 0, false
	}
	uptime, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || uptime < 0 || math.IsNaN(uptime) || math.IsInf(uptime, 0) {
		return 0, false
	}
	return uptime, true
}

func parseLinuxLoadAverage(data string) (float64, float64, float64, bool) {
	fields := strings.Fields(data)
	if len(fields) < 3 {
		return 0, 0, 0, false
	}
	values := make([]float64, 3)
	for i := range values {
		value, err := strconv.ParseFloat(fields[i], 64)
		if err != nil || value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
			return 0, 0, 0, false
		}
		values[i] = value
	}
	return values[0], values[1], values[2], true
}

func parseLinuxLinkSpeedBPS(data string) int64 {
	speedMbps, err := strconv.ParseInt(strings.TrimSpace(data), 10, 64)
	if err != nil || speedMbps <= 0 || speedMbps > math.MaxInt64/1_000_000 {
		return 0
	}
	return speedMbps * 1_000_000
}

func collectLinuxInterfaceLinks(interfaces []NetworkInterfaceSnapshot, readFile func(string) ([]byte, error)) []InterfaceLinkSnapshot {
	links := make([]InterfaceLinkSnapshot, 0, len(interfaces))
	seen := make(map[string]struct{}, len(interfaces))
	for _, networkInterface := range interfaces {
		name := strings.TrimSpace(networkInterface.Name)
		if name == "" {
			continue
		}
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		link := InterfaceLinkSnapshot{
			Interface: name,
			LinkState: interfaceStateFromFlags(networkInterface.Flags),
		}
		if safeLinuxInterfaceName(name) {
			if state, err := readFile(path.Join("/sys/class/net", name, "operstate")); err == nil {
				link.LinkState = normalizeLinkState(string(state))
			}
			if speed, err := readFile(path.Join("/sys/class/net", name, "speed")); err == nil {
				link.SpeedBPS = parseLinuxLinkSpeedBPS(string(speed))
			}
		}
		links = append(links, link)
	}
	return links
}

func parseWindowsExtendedSystemJSON(out string, interfaces []NetworkInterfaceSnapshot, fallbackCPUs int) ExtendedSystemSnapshot {
	snapshot := ExtendedSystemSnapshot{
		LogicalCPUs: fallbackCPUs,
		Interfaces:  defaultInterfaceLinks(interfaces),
	}
	var info windowsExtendedSystemInfo
	data := bytes.TrimPrefix(bytes.TrimSpace([]byte(out)), []byte{0xEF, 0xBB, 0xBF})
	if err := json.Unmarshal(data, &info); err != nil {
		return snapshot
	}
	snapshot.CPUModel = strings.TrimSpace(info.CPUModel)
	if info.LogicalCPUs > 0 {
		snapshot.LogicalCPUs = info.LogicalCPUs
	}
	if info.UptimeSeconds >= 0 && !math.IsNaN(info.UptimeSeconds) && !math.IsInf(info.UptimeSeconds, 0) {
		snapshot.UptimeSeconds = info.UptimeSeconds
	}
	snapshot.VirtualizationHint = detectVirtualizationHint(info.Manufacturer, info.Model)
	if snapshot.VirtualizationHint == "" && info.HypervisorPresent {
		snapshot.VirtualizationHint = "hypervisor-present"
	}
	snapshot.ContainerHint = strings.TrimSpace(info.ContainerHint)

	discoveredLinks := make([]InterfaceLinkSnapshot, 0, len(info.NetworkInterfaces))
	for _, row := range info.NetworkInterfaces {
		name := strings.TrimSpace(row.Interface)
		if name == "" {
			continue
		}
		speed := row.SpeedBPS
		if speed < 0 {
			speed = 0
		}
		discoveredLinks = append(discoveredLinks, InterfaceLinkSnapshot{
			Interface: name,
			LinkState: normalizeLinkState(row.LinkState),
			SpeedBPS:  speed,
		})
	}
	snapshot.Interfaces = mergeWindowsInterfaceLinks(interfaces, discoveredLinks)
	return snapshot
}

func detectVirtualizationHint(vendor, product string) string {
	description := strings.ToLower(strings.TrimSpace(vendor + " " + product))
	switch {
	case strings.Contains(description, "vmware"):
		return "vmware"
	case strings.Contains(description, "virtualbox"), strings.Contains(description, "innotek"):
		return "virtualbox"
	case strings.Contains(description, "microsoft") &&
		(strings.Contains(description, "virtual machine") || strings.Contains(description, "hyper-v")):
		return "hyper-v"
	case strings.Contains(description, "xen"):
		return "xen"
	case strings.Contains(description, "parallels"):
		return "parallels"
	case strings.Contains(description, "bhyve"):
		return "bhyve"
	case strings.Contains(description, "amazon ec2"):
		return "amazon-ec2"
	case strings.Contains(description, "google compute engine"):
		return "google-compute-engine"
	case strings.Contains(description, "openstack"):
		return "openstack"
	case strings.Contains(description, "qemu"), strings.Contains(description, "kvm"), strings.Contains(description, "rhev"):
		return "kvm"
	default:
		return ""
	}
}

func detectContainerHint(cgroup string) string {
	value := strings.ToLower(cgroup)
	switch {
	case strings.Contains(value, "kubepods"):
		return "kubernetes"
	case strings.Contains(value, "docker"):
		return "docker"
	case strings.Contains(value, "libpod"), strings.Contains(value, "podman"):
		return "podman"
	case strings.Contains(value, "containerd"):
		return "containerd"
	case strings.Contains(value, "/lxc"), strings.Contains(value, "lxc.payload"):
		return "lxc"
	case strings.Contains(value, "/machine.slice/machine-"):
		return "systemd-nspawn"
	default:
		return ""
	}
}

func defaultInterfaceLinks(interfaces []NetworkInterfaceSnapshot) []InterfaceLinkSnapshot {
	links := make([]InterfaceLinkSnapshot, 0, len(interfaces))
	seen := make(map[string]struct{}, len(interfaces))
	for _, networkInterface := range interfaces {
		name := strings.TrimSpace(networkInterface.Name)
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		links = append(links, InterfaceLinkSnapshot{
			Interface: name,
			LinkState: interfaceStateFromFlags(networkInterface.Flags),
		})
	}
	return links
}

func mergeWindowsInterfaceLinks(interfaces []NetworkInterfaceSnapshot, discovered []InterfaceLinkSnapshot) []InterfaceLinkSnapshot {
	discoveredByName := make(map[string]InterfaceLinkSnapshot, len(discovered))
	for _, link := range discovered {
		key := strings.ToLower(strings.TrimSpace(link.Interface))
		if key != "" {
			discoveredByName[key] = link
		}
	}
	if len(interfaces) == 0 {
		links := make([]InterfaceLinkSnapshot, 0, len(discoveredByName))
		for _, link := range discoveredByName {
			links = append(links, link)
		}
		sort.Slice(links, func(i, j int) bool {
			return strings.ToLower(links[i].Interface) < strings.ToLower(links[j].Interface)
		})
		return links
	}

	links := defaultInterfaceLinks(interfaces)
	for index := range links {
		if discoveredLink, ok := discoveredByName[strings.ToLower(links[index].Interface)]; ok {
			discoveredLink.Interface = links[index].Interface
			links[index] = discoveredLink
		}
	}
	return links
}

func safeLinuxInterfaceName(name string) bool {
	return name != "" && name != "." && name != ".." && path.Base(name) == name && !strings.ContainsRune(name, '\x00')
}

func normalizeLinkState(value string) string {
	state := strings.ToLower(strings.TrimSpace(value))
	switch state {
	case "up", "down", "unknown", "dormant", "lowerlayerdown", "notpresent", "testing":
		return state
	default:
		return "unknown"
	}
}

func interfaceStateFromFlags(flags string) string {
	for _, flag := range strings.FieldsFunc(strings.ToLower(flags), func(r rune) bool {
		return r == '|' || r == ',' || r == ' '
	}) {
		if flag == "up" {
			return "up"
		}
	}
	if strings.TrimSpace(flags) != "" {
		return "down"
	}
	return "unknown"
}

func float64Pointer(value float64) *float64 {
	return &value
}
