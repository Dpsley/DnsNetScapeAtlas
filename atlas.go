package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var version = "0.2.0"

type Config struct {
	HostID                   string              `json:"host_id"`
	HostName                 string              `json:"host_name"`
	Zone                     string              `json:"zone"`
	AutoDiscoverLocalSubnets *bool               `json:"auto_discover_local_subnets,omitempty"`
	LocalSubnets             []string            `json:"local_subnets"`
	MetricsURL               string              `json:"metrics_url"`
	MetricsService           string              `json:"metrics_service"`
	MetricsAuthToken         string              `json:"metrics_auth_token"`
	MetricsIntervalSec       int                 `json:"metrics_interval_seconds"`
	MetricsJitterMinutes     int                 `json:"metrics_jitter_minutes"`
	StateFile                string              `json:"state_file"`
	IntervalSeconds          int                 `json:"interval_seconds"`
	RequestTimeoutSecs       int                 `json:"request_timeout_seconds"`
	ReverseDNS               ReverseDNSConfig    `json:"reverse_dns"`
	PathInference            PathInferenceConfig `json:"path_inference"`
	Discovery                DiscoveryConfig     `json:"discovery"`
	FlowFilter               FlowFilterConfig    `json:"flow_filter"`
	Networks                 map[string][]string `json:"networks,omitempty"`
	KnownHosts               []KnownHost         `json:"known_hosts"`
}

type ReverseDNSConfig struct {
	Enabled             *bool `json:"enabled,omitempty"`
	TimeoutMilliseconds int   `json:"timeout_milliseconds"`
	SuccessTTLSeconds   int   `json:"success_ttl_seconds"`
	FailureTTLSeconds   int   `json:"failure_ttl_seconds"`
	MaxLookupsPerCycle  int   `json:"max_lookups_per_cycle"`
}

type PathInferenceConfig struct {
	Enabled             *bool `json:"enabled,omitempty"`
	MaxPathsPerSnapshot int   `json:"max_paths_per_snapshot"`
}

type FlowFilterConfig struct {
	Mode         string   `json:"mode"`
	IncludeCIDR  []string `json:"include_cidr"`
	ExcludeCIDR  []string `json:"exclude_cidr"`
	SkipLoopback bool     `json:"skip_loopback"`
}

type KnownHost struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	Zone string   `json:"zone"`
	IPs  []string `json:"ips"`
}

type NamedNet struct {
	Name string
	Net  *net.IPNet
}

type CompiledConfig struct {
	Config
	includeNets       []NamedNet
	excludeNets       []NamedNet
	localNets         []NamedNet
	companyPublicNets []NamedNet
	knownByIP         map[string]KnownHost
	resolvedByIP      map[string]string
	hostZone          string
	autoHostName      bool
}

type HostSnapshot struct {
	ID         string                     `json:"id"`
	Name       string                     `json:"name"`
	Zone       string                     `json:"zone"`
	IPs        []string                   `json:"ips"`
	Interfaces []NetworkInterfaceSnapshot `json:"interfaces"`
	System     SystemSnapshot             `json:"system"`
	Extended   ExtendedSystemSnapshot     `json:"extended_system"`
	Disks      []DiskVolume               `json:"disks"`
	LastSeen   time.Time                  `json:"last_seen"`
}

type NetworkInterfaceSnapshot struct {
	Name       string             `json:"name"`
	MACAddress string             `json:"mac_address,omitempty"`
	MTU        int                `json:"mtu"`
	Flags      string             `json:"flags"`
	Addresses  []InterfaceAddress `json:"addresses"`
}

type InterfaceAddress struct {
	IP            string `json:"ip"`
	CIDR          string `json:"cidr"`
	Subnet        string `json:"subnet"`
	Zone          string `json:"zone"`
	CompanyPublic bool   `json:"company_public"`
}

type SystemSnapshot struct {
	OSName               string `json:"os_name"`
	OSVersion            string `json:"os_version"`
	Kernel               string `json:"kernel"`
	Architecture         string `json:"architecture"`
	MemoryTotalBytes     int64  `json:"memory_total_bytes"`
	MemoryAvailableBytes int64  `json:"memory_available_bytes"`
}

type DiskVolume struct {
	Device         string `json:"device"`
	MountPoint     string `json:"mount_point"`
	Filesystem     string `json:"filesystem"`
	TotalBytes     int64  `json:"total_bytes"`
	AvailableBytes int64  `json:"available_bytes"`
}

type Listener struct {
	Protocol    string `json:"protocol"`
	BindIP      string `json:"bind_ip"`
	Port        int    `json:"port"`
	ProcessName string `json:"process_name,omitempty"`
	PID         int    `json:"pid,omitempty"`
}

type FlowRecord struct {
	Key                 string    `json:"key"`
	SourceID            string    `json:"source_id"`
	SourceName          string    `json:"source_name"`
	SourceIP            string    `json:"source_ip"`
	SourceZone          string    `json:"source_zone"`
	SourceSubnet        string    `json:"source_subnet"`
	SourceCompanyPublic bool      `json:"source_company_public"`
	TargetID            string    `json:"target_id"`
	TargetName          string    `json:"target_name"`
	TargetIP            string    `json:"target_ip"`
	TargetZone          string    `json:"target_zone"`
	TargetSubnet        string    `json:"target_subnet"`
	TargetCompanyPublic bool      `json:"target_company_public"`
	GatewayName         string    `json:"gateway_name,omitempty"`
	GatewayIP           string    `json:"gateway_ip,omitempty"`
	GatewayZone         string    `json:"gateway_zone,omitempty"`
	GatewaySubnet       string    `json:"gateway_subnet,omitempty"`
	GatewayInterface    string    `json:"gateway_interface,omitempty"`
	Protocol            string    `json:"protocol"`
	TargetPort          int       `json:"target_port"`
	SourceProcess       string    `json:"source_process,omitempty"`
	TargetProcess       string    `json:"target_process,omitempty"`
	SourceLocal         bool      `json:"source_local"`
	TargetLocal         bool      `json:"target_local"`
	SourceKind          string    `json:"source_kind"`
	ActiveConnections   int       `json:"active_connections"`
	Observations        int64     `json:"observations"`
	TxBPS               int64     `json:"tx_bps"`
	RxBPS               int64     `json:"rx_bps"`
	PeakTxBPS           int64     `json:"peak_tx_bps"`
	PeakRxBPS           int64     `json:"peak_rx_bps"`
	FirstSeen           time.Time `json:"first_seen"`
	LastSeen            time.Time `json:"last_seen"`
}

type InferredPathRecord struct {
	Key               string    `json:"key"`
	PathID            string    `json:"path_id"`
	SourceID          string    `json:"source_id"`
	SourceName        string    `json:"source_name"`
	SourceIP          string    `json:"source_ip"`
	SourceZone        string    `json:"source_zone"`
	SourceSubnet      string    `json:"source_subnet"`
	ViaID             string    `json:"via_id"`
	ViaName           string    `json:"via_name"`
	ViaIngressIP      string    `json:"via_ingress_ip"`
	ViaEgressIP       string    `json:"via_egress_ip"`
	ViaZone           string    `json:"via_zone"`
	ViaSubnet         string    `json:"via_subnet"`
	TargetID          string    `json:"target_id"`
	TargetName        string    `json:"target_name"`
	TargetIP          string    `json:"target_ip"`
	TargetZone        string    `json:"target_zone"`
	TargetSubnet      string    `json:"target_subnet"`
	ProcessName       string    `json:"process_name"`
	MatchConfidence   string    `json:"match_confidence"`
	IngressProtocol   string    `json:"ingress_protocol"`
	IngressPort       int       `json:"ingress_port"`
	EgressProtocol    string    `json:"egress_protocol"`
	EgressPort        int       `json:"egress_port"`
	ActiveConnections int       `json:"active_connections"`
	TxBPS             int64     `json:"tx_bps"`
	Observations      int64     `json:"observations"`
	FirstSeen         time.Time `json:"first_seen"`
	LastSeen          time.Time `json:"last_seen"`
}

type Snapshot struct {
	Host          HostSnapshot         `json:"host"`
	Gateways      []GatewayObservation `json:"gateways"`
	Listeners     []Listener           `json:"listeners"`
	Flows         []FlowRecord         `json:"flows"`
	InferredPaths []InferredPathRecord `json:"inferred_paths"`
	Discovery     DiscoverySnapshot    `json:"discovery"`
	Day           string               `json:"day"`
	Observed      time.Time            `json:"observed_at"`
	Version       string               `json:"version"`
}

type AgentState struct {
	Day                         string                               `json:"day"`
	Flows                       map[string]*FlowRecord               `json:"flows"`
	InferredPaths               map[string]*InferredPathRecord       `json:"inferred_paths,omitempty"`
	SocketCounters              map[string]SocketCounter             `json:"socket_counters,omitempty"`
	HostnameCache               map[string]HostnameCacheEntry        `json:"hostname_cache,omitempty"`
	Discovery                   DiscoverySnapshot                    `json:"discovery,omitempty"`
	DiscoverySiteContent        map[string]DiscoverySiteContentState `json:"discovery_site_content,omitempty"`
	LastDiscoveryAt             time.Time                            `json:"last_discovery_at,omitempty"`
	DiscoveryConfigFingerprint  string                               `json:"discovery_config_fingerprint,omitempty"`
	ExtendedSystem              ExtendedSystemSnapshot               `json:"extended_system,omitempty"`
	LastExtendedSystemAt        time.Time                            `json:"last_extended_system_at,omitempty"`
	LastAutomaticMetricsAttempt time.Time                            `json:"last_automatic_metrics_attempt,omitempty"`
	NextAutomaticMetricsAttempt time.Time                            `json:"next_automatic_metrics_attempt,omitempty"`
}

type HostnameCacheEntry struct {
	Name      string    `json:"name,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

type SocketCounter struct {
	BytesSent       int64     `json:"bytes_sent"`
	BytesReceived   int64     `json:"bytes_received"`
	HasBytesSent    bool      `json:"has_bytes_sent"`
	HasBytesReceive bool      `json:"has_bytes_received"`
	ObservedAt      time.Time `json:"observed_at"`
}

type SocketRow struct {
	Protocol    string
	State       string
	LocalIP     string
	LocalPort   int
	RemoteIP    string
	RemotePort  int
	ProcessName string
	PID         int
	TxBPS       int64
	RxBPS       int64
	BytesSent   int64
	BytesRecv   int64
	HasBytesTx  bool
	HasBytesRx  bool
}

type windowsSocketRow struct {
	Protocol      string `json:"Protocol"`
	State         string `json:"State"`
	LocalAddress  string `json:"LocalAddress"`
	LocalPort     int    `json:"LocalPort"`
	RemoteAddress string `json:"RemoteAddress"`
	RemotePort    int    `json:"RemotePort"`
	OwningProcess int    `json:"OwningProcess"`
	ProcessName   string `json:"ProcessName"`
}

type windowsListenerRow struct {
	Protocol      string `json:"Protocol"`
	LocalAddress  string `json:"LocalAddress"`
	LocalPort     int    `json:"LocalPort"`
	OwningProcess int    `json:"OwningProcess"`
	ProcessName   string `json:"ProcessName"`
}

type windowsSystemInfo struct {
	Caption                string `json:"Caption"`
	Version                string `json:"Version"`
	BuildNumber            string `json:"BuildNumber"`
	TotalVisibleMemorySize int64  `json:"TotalVisibleMemorySize"`
	FreePhysicalMemory     int64  `json:"FreePhysicalMemory"`
}

type windowsDiskInfo struct {
	DeviceID   string `json:"DeviceID"`
	FileSystem string `json:"FileSystem"`
	Size       int64  `json:"Size"`
	FreeSpace  int64  `json:"FreeSpace"`
}

type Endpoint struct {
	IP   string
	Port int
}

type RouteInfo struct {
	Destination *net.IPNet
	Gateway     string
	Interface   string
	Metric      int
}

type GatewayObservation struct {
	IP                string `json:"ip"`
	Name              string `json:"name"`
	Zone              string `json:"zone"`
	Subnet            string `json:"subnet"`
	Interface         string `json:"interface"`
	DestinationSubnet string `json:"destination_subnet"`
	RouteMetric       int    `json:"route_metric"`
}

type linuxRouteRow struct {
	Destination string `json:"dst"`
	Gateway     string `json:"gateway"`
	Interface   string `json:"dev"`
	Metric      int    `json:"metric"`
}

type windowsRouteRow struct {
	DestinationPrefix string `json:"DestinationPrefix"`
	NextHop           string `json:"NextHop"`
	InterfaceAlias    string `json:"InterfaceAlias"`
	RouteMetric       int    `json:"RouteMetric"`
}

var usersRe = regexp.MustCompile(`users:\(\("([^"]+)",pid=([0-9]+)`)
var bytesSentRe = regexp.MustCompile(`bytes_sent:([0-9]+)`)
var bytesAckedRe = regexp.MustCompile(`bytes_acked:([0-9]+)`)
var bytesReceivedRe = regexp.MustCompile(`bytes_received:([0-9]+)`)
var sendRateRe = regexp.MustCompile(`\bsend\s+([0-9.]+)([KMGT]?bps)\b`)
var htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>\s*(.*?)\s*</title>`)

const (
	defaultReverseDNSTimeoutMilliseconds = 300
	defaultReverseDNSSuccessTTLSeconds   = 86400
	defaultReverseDNSFailureTTLSeconds   = 300
	defaultReverseDNSMaxLookupsPerCycle  = 16
	maxHostnameCacheEntries              = 2048
	maxConcurrentReverseDNSLookups       = 8
	defaultMaxInferredPathsPerSnapshot   = 256
	maxRetainedInferredPaths             = 2048
	defaultExtendedSystemIntervalSeconds = 300
	minAutomaticMetricsIntervalSeconds   = 60
	defaultMetricsJitterMinutes          = 1
	defaultUpgradeRepository             = "Dpsley/DnsNetScapeAtlas"
	defaultUpgradeTimeout                = 5 * time.Minute
	installedPackageName                 = "dnsnetscapeatlas"
	installedServiceName                 = "dnsnetscapeatlas.service"
	installedAtlasBinaryPath             = "/opt/dnsnetscapeatlas/atlas"
	installedAtlasConfigPath             = "/opt/dnsnetscapeatlas/atlas-agent.json"
	installedAtlasServicePath            = "/lib/systemd/system/dnsnetscapeatlas.service"
	serviceVerificationTimeout           = 10 * time.Second
	agentStateInUseExitCode              = 73 // sysexits.h EX_CANTCREAT
)

func main() {
	log.SetFlags(0)

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "collect":
		err = collectCommand(os.Args[2:])
	case "run":
		err = runCommand(os.Args[2:])
	case "sample-config":
		err = sampleConfigCommand()
	case "upgrade":
		err = upgradeCommand(os.Args[2:])
	case "version":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}

	if err != nil {
		log.Print(err)
		if isAgentStateInUse(err) {
			// EX_CANTCREAT: a second state writer cannot be created safely. The
			// systemd unit treats this as a non-restartable operator conflict so
			// it does not spin while a manually started writer owns the lock.
			os.Exit(agentStateInUseExitCode)
		}
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `atlas %s

Commands:
  collect       collect one snapshot and print or push its metrics
  run           collect continuously and push metrics
  upgrade       download, verify, and install the latest GitHub release
  sample-config print a JSON config example
  version       print version

`, version)
}

type githubRelease struct {
	TagName string               `json:"tag_name"`
	Assets  []githubReleaseAsset `json:"assets"`
}

type githubReleaseAsset struct {
	Name        string `json:"name"`
	DownloadURL string `json:"browser_download_url"`
}

type systemCommandRunner func(context.Context, string, ...string) ([]byte, error)

type installedServiceState struct {
	ActiveState  string
	SubState     string
	MainPID      int
	InvocationID string
}

func upgradeCommand(args []string) error {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	repository := fs.String("repository", defaultUpgradeRepository, "GitHub owner/repository")
	githubToken := fs.String("token", os.Getenv("ATLAS_GITHUB_TOKEN"), "GitHub token for a private repository (or ATLAS_GITHUB_TOKEN)")
	force := fs.Bool("force", false, "reinstall even when the latest version is already installed")
	noRestart := fs.Bool("no-restart", false, "do not restart dnsnetscapeatlas.service after installation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if runtime.GOOS != "linux" {
		return fmt.Errorf("upgrade is supported only on Linux, current OS is %s", runtime.GOOS)
	}

	arch, err := debianArchitecture(runtime.GOARCH)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultUpgradeTimeout)
	defer cancel()
	client := &http.Client{Timeout: defaultUpgradeTimeout}
	apiURL := "https://api.github.com/repos/" + strings.Trim(*repository, "/") + "/releases/latest"

	var release githubRelease
	if err := getJSON(ctx, client, apiURL, &release, *githubToken); err != nil {
		return fmt.Errorf("fetch latest release: %w", err)
	}
	latestVersion := strings.TrimPrefix(strings.TrimSpace(release.TagName), "v")
	if latestVersion == "" {
		return errors.New("latest GitHub release does not contain a version tag")
	}
	packageVersion, packageInstalled := installedDebPackageVersion(ctx)
	binaryVersion, binaryInstalled := installedAtlasBinaryVersion(ctx)
	requiredFilesPresent := installationFilesPresent(
		installedAtlasConfigPath,
		installedAtlasServicePath,
	)
	installRequired := upgradeInstallationRequired(
		latestVersion,
		packageVersion,
		packageInstalled,
		binaryVersion,
		binaryInstalled,
		requiredFilesPresent,
		*force,
	)

	if installRequired {
		packageName := fmt.Sprintf("dnsnetscapeatlas_%s_%s.deb", latestVersion, arch)
		packageAsset, ok := releaseAssetByName(release.Assets, packageName)
		if !ok {
			return fmt.Errorf("release %s does not contain %s", release.TagName, packageName)
		}
		checksumAsset, ok := releaseAssetByName(release.Assets, "SHA256SUMS")
		if !ok {
			return fmt.Errorf("release %s does not contain SHA256SUMS", release.TagName)
		}

		checksumData, err := downloadBytes(ctx, client, checksumAsset.DownloadURL, 1<<20, *githubToken)
		if err != nil {
			return fmt.Errorf("download SHA256SUMS: %w", err)
		}
		expectedChecksum, err := checksumForFile(string(checksumData), packageName)
		if err != nil {
			return err
		}
		packageData, err := downloadBytes(ctx, client, packageAsset.DownloadURL, 200<<20, *githubToken)
		if err != nil {
			return fmt.Errorf("download %s: %w", packageName, err)
		}
		actualChecksum := fmt.Sprintf("%x", sha256.Sum256(packageData))
		if !strings.EqualFold(actualChecksum, expectedChecksum) {
			return fmt.Errorf("SHA256 mismatch for %s: got %s, want %s", packageName, actualChecksum, expectedChecksum)
		}

		tempDir, err := os.MkdirTemp("", "dnsnetscapeatlas-upgrade-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tempDir)
		packagePath := filepath.Join(tempDir, packageName)
		if err := os.WriteFile(packagePath, packageData, 0o600); err != nil {
			return err
		}
		if err := verifyDebPackage(packagePath, latestVersion, arch); err != nil {
			return err
		}

		install := exec.CommandContext(ctx, "apt-get", debianPackageInstallArgs(packagePath)...)
		install.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		install.Stdout = os.Stdout
		install.Stderr = os.Stderr
		if err := install.Run(); err != nil {
			return fmt.Errorf("install %s: %w", packageName, err)
		}
	}

	if *noRestart {
		fmt.Printf("DnsNetScapeAtlas %s is installed; service reconciliation skipped (--no-restart)\n", latestVersion)
		return nil
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("DnsNetScapeAtlas is installed, but systemctl is unavailable; rerun with --no-restart only when service management is intentionally external")
	}
	serviceState, err := reconcileInstalledService(
		ctx,
		latestVersion,
		installedAtlasConfigPath,
		runSystemCommand,
	)
	if err != nil {
		return fmt.Errorf("DnsNetScapeAtlas %s is installed, but the single service instance is not healthy: %w", latestVersion, err)
	}
	fmt.Printf("DnsNetScapeAtlas %s is installed; %s is enabled and running as PID %d\n",
		latestVersion, installedServiceName, serviceState.MainPID)
	return nil
}

func installedDebPackageVersion(ctx context.Context) (string, bool) {
	output, err := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${Status}\n${Version}\n", installedPackageName).Output()
	if err != nil {
		return "", false
	}
	return parseInstalledDebPackageVersion(string(output))
}

func parseInstalledDebPackageVersion(output string) (string, bool) {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) < 2 || strings.TrimSpace(lines[0]) != "install ok installed" {
		return "", false
	}
	installedVersion := strings.TrimSpace(lines[1])
	return installedVersion, installedVersion != ""
}

func upgradeInstallationRequired(
	latestVersion string,
	packageVersion string,
	packageInstalled bool,
	binaryVersion string,
	binaryInstalled bool,
	requiredFilesPresent bool,
	force bool,
) bool {
	return force || !packageInstalled || !binaryInstalled || !requiredFilesPresent ||
		packageVersion != latestVersion || binaryVersion != latestVersion
}

func installationFilesPresent(paths ...string) bool {
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	return true
}

func debianPackageInstallArgs(packagePath string) []string {
	return []string{
		"-o", "Dpkg::Options::=--force-confold",
		"-o", "Dpkg::Options::=--force-confmiss",
		"install", "-y", "--reinstall", packagePath,
	}
}

func installedAtlasBinaryVersion(ctx context.Context) (string, bool) {
	output, err := exec.CommandContext(ctx, installedAtlasBinaryPath, "version").Output()
	if err != nil {
		return "", false
	}
	installedVersion := strings.TrimSpace(string(output))
	return installedVersion, installedVersion != ""
}

func runSystemCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func reconcileInstalledService(
	ctx context.Context,
	expectedVersion string,
	configPath string,
	run systemCommandRunner,
) (installedServiceState, error) {
	statePath, err := agentStatePathFromConfig(configPath)
	if err != nil {
		return installedServiceState{}, fmt.Errorf("read installed config %q: %w", configPath, err)
	}
	lockPath := statePath + ".lock"

	for _, args := range [][]string{
		{"daemon-reload"},
		{"enable", installedServiceName},
		{"restart", installedServiceName},
	} {
		if output, err := run(ctx, "systemctl", args...); err != nil {
			return installedServiceState{}, fmt.Errorf("systemctl %s failed: %s", strings.Join(args, " "), commandFailure(output, err))
		}
	}
	if output, err := run(ctx, "systemctl", "is-enabled", "--quiet", installedServiceName); err != nil {
		return installedServiceState{}, fmt.Errorf("service is not enabled: %s", commandFailure(output, err))
	}

	deadline := time.Now().Add(serviceVerificationTimeout)
	var lastState installedServiceState
	var lastOwner *agentStateLockOwner
	var lastLockProbeErr error
	stable := 0
	stablePID := 0
	stableInvocationID := ""
	for time.Now().Before(deadline) {
		output, stateErr := run(ctx, "systemctl", "show", installedServiceName,
			"--property=ActiveState", "--property=SubState", "--property=MainPID",
			"--property=InvocationID")
		if stateErr == nil {
			lastState = parseInstalledServiceState(string(output))
			lastOwner = readAgentStateLockOwner(lockPath)
			lockHeld, lockErr := agentStateLockIsHeld(lockPath)
			lastLockProbeErr = lockErr
			ownerMatches := lastOwner != nil &&
				lastOwner.PID == lastState.MainPID &&
				lastOwner.Operation == "run" &&
				lastOwner.Version == expectedVersion &&
				lastOwner.InvocationID != "" &&
				lastOwner.InvocationID == lastState.InvocationID
			if lastState.ActiveState == "active" && lastState.SubState == "running" &&
				lastState.MainPID > 0 && ownerMatches && lockErr == nil && lockHeld {
				if stablePID == lastState.MainPID && stableInvocationID == lastState.InvocationID {
					stable++
				} else {
					stablePID = lastState.MainPID
					stableInvocationID = lastState.InvocationID
					stable = 1
				}
				if stable >= 2 {
					return lastState, nil
				}
			} else {
				stable = 0
				stablePID = 0
				stableInvocationID = ""
			}
		} else {
			stable = 0
			stablePID = 0
			stableInvocationID = ""
		}
		timer := time.NewTimer(300 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return installedServiceState{}, ctx.Err()
		case <-timer.C:
		}
	}

	status, _ := run(ctx, "systemctl", "status", "--no-pager", "--full", installedServiceName)
	detail := fmt.Sprintf("active=%s sub=%s main_pid=%d", lastState.ActiveState, lastState.SubState, lastState.MainPID)
	if lastOwner != nil {
		detail += fmt.Sprintf(", recorded state lock metadata=atlas %s pid %d version %s", lastOwner.Operation, lastOwner.PID, lastOwner.Version)
	}
	if lastLockProbeErr != nil {
		detail += ", state lock probe=" + lastLockProbeErr.Error()
	}
	if trimmed := strings.TrimSpace(string(status)); trimmed != "" {
		detail += "; " + trimmed
	}
	return installedServiceState{}, errors.New(detail)
}

func commandFailure(output []byte, err error) string {
	if message := strings.TrimSpace(string(output)); message != "" {
		return message
	}
	return err.Error()
}

func parseInstalledServiceState(output string) installedServiceState {
	state := installedServiceState{}
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "ActiveState":
			state.ActiveState = value
		case "SubState":
			state.SubState = value
		case "MainPID":
			state.MainPID, _ = strconv.Atoi(value)
		case "InvocationID":
			state.InvocationID = value
		}
	}
	return state
}

func agentStatePathFromConfig(configPath string) (string, error) {
	payload, err := os.ReadFile(configPath)
	if err != nil {
		return "", err
	}
	var cfg Config
	if err := json.Unmarshal(payload, &cfg); err != nil {
		return "", err
	}
	statePath := strings.TrimSpace(cfg.StateFile)
	if statePath == "" {
		statePath = "atlas-agent-state.json"
	}
	if !filepath.IsAbs(statePath) {
		statePath = filepath.Join(filepath.Dir(configPath), statePath)
	}
	return filepath.Clean(statePath), nil
}

func debianArchitecture(goarch string) (string, error) {
	switch goarch {
	case "amd64", "arm64":
		return goarch, nil
	default:
		return "", fmt.Errorf("unsupported architecture %q", goarch)
	}
}

func getJSON(ctx context.Context, client *http.Client, endpoint string, target any, githubToken string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	setGitHubHeaders(req, githubToken)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return githubHTTPError(req, resp, githubToken)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(target)
}

func downloadBytes(ctx context.Context, client *http.Client, endpoint string, maxBytes int64, githubToken string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	setGitHubHeaders(req, githubToken)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, githubHTTPError(req, resp, githubToken)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func setGitHubHeaders(req *http.Request, githubToken string) {
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "DnsNetScapeAtlas/"+version)
	if token := strings.TrimSpace(githubToken); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

func githubHTTPError(req *http.Request, resp *http.Response, githubToken string) error {
	message := fmt.Sprintf("%s returned %s", safeEndpointURL(req.URL), resp.Status)
	if resp.StatusCode == http.StatusNotFound && strings.TrimSpace(githubToken) == "" {
		message += "; set ATLAS_GITHUB_TOKEN when the repository is private"
	}
	return errors.New(message)
}

func releaseAssetByName(assets []githubReleaseAsset, name string) (githubReleaseAsset, bool) {
	for _, asset := range assets {
		if asset.Name == name && asset.DownloadURL != "" {
			return asset, true
		}
	}
	return githubReleaseAsset{}, false
}

func checksumForFile(checksums, filename string) (string, error) {
	for _, line := range strings.Split(checksums, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == filename {
			if len(fields[0]) != sha256.Size*2 {
				break
			}
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("SHA256SUMS does not contain a valid checksum for %s", filename)
}

func verifyDebPackage(path, wantVersion, wantArch string) error {
	out, err := exec.Command("dpkg-deb", "-f", path, "Package", "Version", "Architecture").Output()
	if err != nil {
		return fmt.Errorf("inspect downloaded package: %w", err)
	}
	packageName, packageVersion, packageArch, err := parseDebPackageMetadata(string(out))
	if err != nil {
		return err
	}
	if packageName != "dnsnetscapeatlas" || packageVersion != wantVersion || packageArch != wantArch {
		return fmt.Errorf("unexpected package metadata: %q", strings.TrimSpace(string(out)))
	}
	return nil
}

func parseDebPackageMetadata(out string) (string, string, string, error) {
	values := map[string]string{}
	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), ":")
		if ok {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	if err := scanner.Err(); err != nil {
		return "", "", "", err
	}
	packageName := values["Package"]
	packageVersion := values["Version"]
	packageArch := values["Architecture"]
	if packageName == "" || packageVersion == "" || packageArch == "" {
		return "", "", "", fmt.Errorf("unexpected package metadata: %q", strings.TrimSpace(out))
	}
	return packageName, packageVersion, packageArch, nil
}

func collectCommand(args []string) error {
	fs := flag.NewFlagSet("collect", flag.ExitOnError)
	configPath := fs.String("config", defaultConfigPath(), "agent config JSON")
	printOnly := fs.Bool("print", false, "print snapshot JSON")
	send := fs.Bool("send", false, "push snapshot metrics to metrics_url")
	noState := fs.Bool("no-state", false, "do not read or write the agent state (safe for a concurrent one-shot audit)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}

	state := newAgentState()
	var stateLock *agentStateLock
	if !*noState {
		stateLock, err = acquireAgentStateLock(cfg.StateFile, "collect", *configPath)
		if err != nil {
			return err
		}
		defer stateLock.Close()
		state, err = loadAgentState(cfg.StateFile)
		if err != nil {
			return err
		}
	}

	snapshot, err := collectSnapshot(cfg, &state, true)
	if err != nil {
		return err
	}

	if !*noState {
		if err := saveAgentState(cfg.StateFile, state); err != nil {
			return err
		}
	}

	if *printOnly || !*send {
		return writeJSON(os.Stdout, snapshot)
	}

	return sendSnapshot(cfg, snapshot)
}

func runCommand(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	configPath := fs.String("config", defaultConfigPath(), "agent config JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	if cfg.MetricsURL == "" {
		return errors.New("metrics_url is required for run")
	}

	interval := time.Duration(cfg.IntervalSeconds) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}

	stateLock, err := acquireAgentStateLock(cfg.StateFile, "run", *configPath)
	if err != nil {
		return err
	}
	defer stateLock.Close()
	state, err := loadAgentState(cfg.StateFile)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if normalizeAutomaticMetricsSchedule(now, &state, cfg) {
		if err := saveAgentState(cfg.StateFile, state); err != nil {
			return fmt.Errorf("save metrics schedule: %w", err)
		}
	}
	log.Printf("next automatic metrics push: %s", state.NextAutomaticMetricsAttempt.Format(time.RFC3339))

	for {
		snapshot, err := collectSnapshot(cfg, &state, false)
		if err != nil {
			log.Printf("collect failed: %v", err)
			time.Sleep(interval)
			continue
		}

		now = time.Now().UTC()
		if automaticMetricsPushDue(now, state, cfg) {
			state.LastAutomaticMetricsAttempt = now
			state.NextAutomaticMetricsAttempt = now.Add(automaticMetricsInterval(cfg))
			if err := saveAgentState(cfg.StateFile, state); err != nil {
				log.Printf("state save before metrics push failed: %v", err)
				time.Sleep(interval)
				continue
			}
			if err := pushPrometheusMetrics(cfg, snapshot); err != nil {
				log.Printf("metrics push failed: %v", err)
			}
			log.Printf("next automatic metrics push: %s", state.NextAutomaticMetricsAttempt.Format(time.RFC3339))
		} else if err := saveAgentState(cfg.StateFile, state); err != nil {
			log.Printf("state save failed: %v", err)
		}

		time.Sleep(interval)
	}
}

func automaticMetricsInterval(cfg CompiledConfig) time.Duration {
	seconds := cfg.MetricsIntervalSec
	if seconds < minAutomaticMetricsIntervalSeconds {
		seconds = minAutomaticMetricsIntervalSeconds
	}
	return time.Duration(seconds) * time.Second
}

func initialAutomaticMetricsPush(now time.Time, cfg CompiledConfig) time.Time {
	interval := automaticMetricsInterval(cfg)
	windowMinutes := cfg.MetricsJitterMinutes
	if windowMinutes <= 0 {
		windowMinutes = defaultMetricsJitterMinutes
	}
	window := time.Duration(windowMinutes) * time.Minute
	if window > interval {
		window = interval
	}
	if window < time.Second {
		window = time.Second
	}
	sum := sha256.Sum256([]byte(cfg.HostID))
	var value uint64
	for _, part := range sum[:8] {
		value = value<<8 | uint64(part)
	}
	offset := time.Duration(value%uint64(window/time.Second)) * time.Second
	intervalSeconds := int64(interval / time.Second)
	candidate := time.Unix((now.UTC().Unix()/intervalSeconds)*intervalSeconds, 0).UTC().Add(offset)
	if !candidate.After(now) {
		candidate = candidate.Add(interval)
	}
	return candidate
}

func normalizeAutomaticMetricsSchedule(now time.Time, state *AgentState, cfg CompiledConfig) bool {
	interval := automaticMetricsInterval(cfg)
	if state.NextAutomaticMetricsAttempt.IsZero() || !state.NextAutomaticMetricsAttempt.After(now) {
		state.NextAutomaticMetricsAttempt = initialAutomaticMetricsPush(now, cfg)
		return true
	}
	if !state.LastAutomaticMetricsAttempt.IsZero() {
		earliest := state.LastAutomaticMetricsAttempt.Add(interval)
		if state.NextAutomaticMetricsAttempt.Before(earliest) {
			state.NextAutomaticMetricsAttempt = earliest
			return true
		}
	}
	return false
}

func automaticMetricsPushDue(now time.Time, state AgentState, cfg CompiledConfig) bool {
	if state.NextAutomaticMetricsAttempt.IsZero() || now.Before(state.NextAutomaticMetricsAttempt) {
		return false
	}
	return state.LastAutomaticMetricsAttempt.IsZero() ||
		!now.Before(state.LastAutomaticMetricsAttempt.Add(automaticMetricsInterval(cfg)))
}

func sampleConfigCommand() error {
	return writeJSON(os.Stdout, sampleConfig())
}

func sampleConfig() Config {
	reverseDNSEnabled := false
	autoDiscoverLocalSubnets := true
	pathInferenceEnabled := true
	return Config{
		HostID:                   "",
		HostName:                 "",
		Zone:                     "auto",
		AutoDiscoverLocalSubnets: &autoDiscoverLocalSubnets,
		LocalSubnets:             []string{},
		MetricsURL:               "",
		MetricsService:           "",
		MetricsAuthToken:         "",
		MetricsIntervalSec:       minAutomaticMetricsIntervalSeconds,
		MetricsJitterMinutes:     defaultMetricsJitterMinutes,
		StateFile:                "atlas-agent-state.json",
		IntervalSeconds:          5,
		RequestTimeoutSecs:       5,
		ReverseDNS: ReverseDNSConfig{
			Enabled:             &reverseDNSEnabled,
			TimeoutMilliseconds: defaultReverseDNSTimeoutMilliseconds,
			SuccessTTLSeconds:   defaultReverseDNSSuccessTTLSeconds,
			FailureTTLSeconds:   defaultReverseDNSFailureTTLSeconds,
			MaxLookupsPerCycle:  defaultReverseDNSMaxLookupsPerCycle,
		},
		PathInference: PathInferenceConfig{
			Enabled:             &pathInferenceEnabled,
			MaxPathsPerSnapshot: defaultMaxInferredPathsPerSnapshot,
		},
		Discovery: defaultDiscoveryConfig(),
		FlowFilter: FlowFilterConfig{
			Mode:         "all",
			IncludeCIDR:  []string{},
			ExcludeCIDR:  []string{"127.0.0.0/8"},
			SkipLoopback: true,
		},
		Networks:   map[string][]string{},
		KnownHosts: []KnownHost{},
	}
}

func loadConfig(path string) (CompiledConfig, error) {
	var cfg Config
	data, err := os.ReadFile(path)
	if err != nil {
		return CompiledConfig{}, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return CompiledConfig{}, err
	}
	if err := reconcileLocalSubnets(&cfg); err != nil {
		return CompiledConfig{}, fmt.Errorf("discover local subnets: %w", err)
	}
	autoHostID := strings.TrimSpace(cfg.HostID) == ""
	autoHostName := strings.TrimSpace(cfg.HostName) == ""
	var systemHostName string
	if autoHostID || autoHostName {
		host, err := os.Hostname()
		if err != nil {
			return CompiledConfig{}, fmt.Errorf("detect hostname: %w", err)
		}
		if strings.TrimSpace(host) == "" {
			return CompiledConfig{}, errors.New("detected hostname is empty")
		}
		systemHostName = strings.TrimSpace(host)
	}
	if autoHostID {
		interfaces, _ := collectNetworkInterfaces(nil, nil)
		routes, _ := collectRoutes()
		cfg.HostID = automaticHostID(systemHostName, interfaces, routes)
	}
	if autoHostName {
		cfg.HostName = fallback(systemHostName, cfg.HostID)
	}
	if cfg.StateFile == "" {
		cfg.StateFile = defaultAgentStatePath()
	} else {
		cfg.StateFile = resolveDataPath(cfg.StateFile)
	}
	if cfg.IntervalSeconds <= 0 {
		cfg.IntervalSeconds = 5
	}
	if cfg.RequestTimeoutSecs <= 0 {
		cfg.RequestTimeoutSecs = 5
	}
	if cfg.ReverseDNS.Enabled == nil {
		enabled := false
		cfg.ReverseDNS.Enabled = &enabled
	}
	if cfg.ReverseDNS.TimeoutMilliseconds <= 0 {
		cfg.ReverseDNS.TimeoutMilliseconds = defaultReverseDNSTimeoutMilliseconds
	}
	if cfg.ReverseDNS.SuccessTTLSeconds <= 0 {
		cfg.ReverseDNS.SuccessTTLSeconds = defaultReverseDNSSuccessTTLSeconds
	}
	if cfg.ReverseDNS.FailureTTLSeconds <= 0 {
		cfg.ReverseDNS.FailureTTLSeconds = defaultReverseDNSFailureTTLSeconds
	}
	if cfg.ReverseDNS.MaxLookupsPerCycle <= 0 {
		cfg.ReverseDNS.MaxLookupsPerCycle = defaultReverseDNSMaxLookupsPerCycle
	}
	if cfg.PathInference.Enabled == nil {
		enabled := true
		cfg.PathInference.Enabled = &enabled
	}
	if cfg.PathInference.MaxPathsPerSnapshot <= 0 {
		cfg.PathInference.MaxPathsPerSnapshot = defaultMaxInferredPathsPerSnapshot
	}
	cfg.Discovery = normalizeDiscoveryConfig(cfg.Discovery)
	if cfg.MetricsService == "" {
		cfg.MetricsService = "dnsnetscapeatlas-" + cfg.HostID
	}
	if cfg.MetricsAuthToken == "" {
		cfg.MetricsAuthToken = os.Getenv("ATLAS_METRICS_TOKEN")
	}
	if cfg.MetricsIntervalSec < minAutomaticMetricsIntervalSeconds {
		cfg.MetricsIntervalSec = minAutomaticMetricsIntervalSeconds
	}
	if cfg.MetricsJitterMinutes <= 0 {
		cfg.MetricsJitterMinutes = defaultMetricsJitterMinutes
	}
	maxJitterMinutes := cfg.MetricsIntervalSec / 60
	if cfg.MetricsJitterMinutes > maxJitterMinutes {
		cfg.MetricsJitterMinutes = maxJitterMinutes
	}
	if cfg.FlowFilter.Mode == "" {
		cfg.FlowFilter.Mode = "peer"
	}
	cfg.FlowFilter.Mode = strings.ToLower(strings.TrimSpace(cfg.FlowFilter.Mode))
	switch cfg.FlowFilter.Mode {
	case "peer", "remote", "either", "off", "all":
	default:
		return CompiledConfig{}, fmt.Errorf("unsupported flow_filter.mode %q", cfg.FlowFilter.Mode)
	}
	if cfg.FlowFilter.SkipLoopback {
		cfg.FlowFilter.ExcludeCIDR = append(cfg.FlowFilter.ExcludeCIDR, "127.0.0.0/8", "::1/128")
	}
	cfg.Zone = normalizeConfiguredZone(cfg.Zone)

	cc := CompiledConfig{
		Config:       cfg,
		knownByIP:    map[string]KnownHost{},
		autoHostName: autoHostName,
	}
	for i, host := range cc.KnownHosts {
		if host.ID == "" {
			host.ID = host.Name
		}
		if host.ID == "" {
			return CompiledConfig{}, errors.New("known_hosts entry requires id or name")
		}
		normalizedIPs := make([]string, 0, len(host.IPs))
		for _, ip := range host.IPs {
			normalized := normalizeIP(ip)
			if net.ParseIP(normalized) == nil {
				return CompiledConfig{}, fmt.Errorf("known host %q has invalid IP %q", host.ID, ip)
			}
			if existing, ok := cc.knownByIP[normalized]; ok && existing.ID != host.ID {
				return CompiledConfig{}, fmt.Errorf("IP %q belongs to both %q and %q", normalized, existing.ID, host.ID)
			}
			normalizedIPs = append(normalizedIPs, normalized)
		}
		host.IPs = uniqueStrings(normalizedIPs)
		cc.KnownHosts[i] = host
		for _, normalized := range host.IPs {
			cc.knownByIP[normalized] = host
		}
	}

	include := cfg.FlowFilter.IncludeCIDR
	if len(include) == 0 {
		for _, cidrs := range cfg.Networks {
			include = append(include, cidrs...)
		}
	}
	for _, cidr := range cfg.LocalSubnets {
		named, err := parseNamedCIDR("internal", cidr)
		if err != nil {
			return CompiledConfig{}, err
		}
		cc.localNets = append(cc.localNets, named)
		cc.includeNets = append(cc.includeNets, named)
	}
	for _, cidr := range include {
		named, err := parseNamedCIDR("", cidr)
		if err != nil {
			return CompiledConfig{}, err
		}
		cc.includeNets = append(cc.includeNets, named)
	}
	for name, cidrs := range cfg.Networks {
		for _, cidr := range cidrs {
			named, err := parseNamedCIDR(name, cidr)
			if err != nil {
				return CompiledConfig{}, err
			}
			cc.includeNets = append(cc.includeNets, named)
			if isCompanyPublicNetwork(name) {
				cc.companyPublicNets = append(cc.companyPublicNets, named)
			}
		}
	}
	for _, cidr := range cfg.FlowFilter.ExcludeCIDR {
		named, err := parseNamedCIDR("", cidr)
		if err != nil {
			return CompiledConfig{}, err
		}
		cc.excludeNets = append(cc.excludeNets, named)
	}
	if (cfg.FlowFilter.Mode == "peer" || cfg.FlowFilter.Mode == "remote" || cfg.FlowFilter.Mode == "either") && len(cc.includeNets) == 0 {
		return CompiledConfig{}, fmt.Errorf("flow_filter.mode %q requires include_cidr or networks", cfg.FlowFilter.Mode)
	}
	return cc, nil
}

func reconcileLocalSubnets(cfg *Config) error {
	enabled := cfg.AutoDiscoverLocalSubnets == nil || *cfg.AutoDiscoverLocalSubnets
	if cfg.AutoDiscoverLocalSubnets == nil {
		value := true
		cfg.AutoDiscoverLocalSubnets = &value
	}
	if !enabled {
		return nil
	}

	interfaces, err := collectNetworkInterfaces(nil, nil)
	if err != nil {
		return err
	}
	cfg.LocalSubnets = localSubnetsFromInterfaces(interfaces)
	return nil
}

func automaticHostID(hostName string, interfaces []NetworkInterfaceSnapshot, routes []RouteInfo) string {
	hostName = strings.TrimSpace(hostName)
	if hostName == "" {
		hostName = "unknown-host"
	}
	if ip := primaryIdentityIP(interfaces, routes); ip != "" {
		return hostName + "@" + ip
	}
	return hostName
}

func primaryIdentityIP(interfaces []NetworkInterfaceSnapshot, routes []RouteInfo) string {
	defaultInterfaces := map[string]int{}
	for _, route := range routes {
		if route.Destination == nil {
			continue
		}
		ones, bits := route.Destination.Mask.Size()
		if ones != 0 || (bits != 32 && bits != 128) || route.Interface == "" {
			continue
		}
		if metric, exists := defaultInterfaces[route.Interface]; !exists || route.Metric < metric {
			defaultInterfaces[route.Interface] = route.Metric
		}
	}

	type candidate struct {
		ip              string
		priority        int
		hasDefaultRoute bool
		routeMetric     int
	}
	var candidates []candidate
	for _, networkInterface := range interfaces {
		routeMetric, hasDefaultRoute := defaultInterfaces[networkInterface.Name]
		virtual := likelyVirtualInterface(networkInterface.Name)
		for _, address := range networkInterface.Addresses {
			ip := net.ParseIP(address.IP)
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
				continue
			}
			priority := 20
			if ip.To4() == nil {
				priority += 4
			}
			if !ip.IsPrivate() {
				priority += 2
			}
			if virtual {
				priority += 8
			}
			candidates = append(candidates, candidate{
				ip: ip.String(), priority: priority,
				hasDefaultRoute: hasDefaultRoute, routeMetric: routeMetric,
			})
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].hasDefaultRoute != candidates[j].hasDefaultRoute {
			return candidates[i].hasDefaultRoute
		}
		if candidates[i].hasDefaultRoute && candidates[i].routeMetric != candidates[j].routeMetric {
			return candidates[i].routeMetric < candidates[j].routeMetric
		}
		if candidates[i].priority != candidates[j].priority {
			return candidates[i].priority < candidates[j].priority
		}
		return candidates[i].ip < candidates[j].ip
	})
	if len(candidates) == 0 {
		return ""
	}
	return candidates[0].ip
}

func likelyVirtualInterface(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range []string{"br-", "docker", "veth", "virbr", "vmnet", "vbox", "zt", "tailscale", "wg"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func normalizeConfiguredZone(zone string) string {
	switch strings.ToLower(strings.TrimSpace(zone)) {
	case "internal", "external", "mixed":
		return strings.ToLower(strings.TrimSpace(zone))
	default:
		return "auto"
	}
}

func parseNamedCIDR(name, cidr string) (NamedNet, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return NamedNet{}, fmt.Errorf("bad cidr %q: %w", cidr, err)
	}
	return NamedNet{Name: name, Net: ipnet}, nil
}

func collectSnapshot(cfg CompiledConfig, state *AgentState, forceDiscovery bool) (Snapshot, error) {
	now := time.Now().UTC()
	day := now.Format("2006-01-02")
	if state.Day != day {
		state.Day = day
		state.Flows = map[string]*FlowRecord{}
		state.InferredPaths = map[string]*InferredPathRecord{}
	}
	if state.Flows == nil {
		state.Flows = map[string]*FlowRecord{}
	}
	if state.InferredPaths == nil {
		state.InferredPaths = map[string]*InferredPathRecord{}
	}

	interfaces, err := collectNetworkInterfaces(cfg.localNets, cfg.companyPublicNets)
	if err != nil {
		return Snapshot{}, fmt.Errorf("collect network interfaces: %w", err)
	}
	if extendedSystemCollectionDue(state, now, forceDiscovery) {
		state.ExtendedSystem = collectExtendedSystemSnapshot(interfaces)
		state.LastExtendedSystemAt = now
	}
	cfg.HostName = resolveAutomaticHostName(cfg, state, interfaces, now, net.DefaultResolver)
	ips := uniqueStrings(append(configuredLocalIPs(cfg), interfaceIPs(interfaces)...))
	hostZone := resolvedHostZoneFromInterfaces(cfg, interfaces, configuredLocalIPs(cfg))
	cfg.hostZone = hostZone
	pruneSuppressedFlows(cfg, state.Flows)
	listeners, err := collectListeners()
	if err != nil {
		return Snapshot{}, err
	}
	discovery := DiscoverySnapshot{
		Enabled:    false,
		Vantage:    cfg.Discovery.Vantage,
		ObservedAt: now,
	}
	if cfg.Discovery.Enabled {
		if discoveryCollectionDue(cfg.Discovery, state, now, forceDiscovery) {
			discoverySnapshot := collectDiscoverySnapshot(cfg.Discovery, listeners, now)
			state.DiscoverySiteContent = markDiscoverySiteContentChanges(
				&discoverySnapshot,
				state.DiscoverySiteContent,
				state.Discovery,
				now,
			)
			state.Discovery = discoverySnapshot
			state.LastDiscoveryAt = now
			state.DiscoveryConfigFingerprint = discoveryConfigFingerprint(cfg.Discovery)
		}
		discovery = state.Discovery
	} else {
		discovery = disableDiscoveryState(cfg.Discovery, state, now)
	}
	sockets, err := collectSockets()
	if err != nil {
		return Snapshot{}, err
	}
	routes, _ := collectRoutes()
	applySocketRates(state, sockets, now)
	cfg.resolvedByIP = resolvePeerHostnames(cfg, state, sockets, now, net.DefaultResolver)
	gateways := gatewayObservations(cfg, interfaces, routes)

	for _, flow := range state.Flows {
		flow.ActiveConnections = 0
		flow.TxBPS = 0
		flow.RxBPS = 0
	}
	for _, path := range state.InferredPaths {
		path.ActiveConnections = 0
		path.TxBPS = 0
	}

	current := map[string]*FlowRecord{}
	listenerIndex := buildListenerIndex(listeners)
	for _, sock := range sockets {
		if !shouldCaptureSocket(cfg, sock, listenerIndex) {
			continue
		}
		flow := socketToFlow(cfg, sock, listenerIndex, routes, now)
		if flow == nil {
			continue
		}
		if existing := current[flow.Key]; existing != nil {
			existing.ActiveConnections += flow.ActiveConnections
			existing.TxBPS += flow.TxBPS
			existing.RxBPS += flow.RxBPS
			existing.PeakTxBPS = existing.TxBPS
			existing.PeakRxBPS = existing.RxBPS
			continue
		}
		current[flow.Key] = flow
	}

	for key, flow := range current {
		if existing := state.Flows[key]; existing != nil {
			existing.SourceName = flow.SourceName
			existing.SourceIP = flow.SourceIP
			existing.SourceZone = flow.SourceZone
			existing.SourceSubnet = flow.SourceSubnet
			existing.SourceCompanyPublic = flow.SourceCompanyPublic
			existing.SourceLocal = flow.SourceLocal
			existing.TargetName = flow.TargetName
			existing.TargetIP = flow.TargetIP
			existing.TargetZone = flow.TargetZone
			existing.TargetSubnet = flow.TargetSubnet
			existing.TargetCompanyPublic = flow.TargetCompanyPublic
			existing.TargetLocal = flow.TargetLocal
			existing.GatewayName = flow.GatewayName
			existing.GatewayIP = flow.GatewayIP
			existing.GatewayZone = flow.GatewayZone
			existing.GatewaySubnet = flow.GatewaySubnet
			existing.GatewayInterface = flow.GatewayInterface
			if flow.SourceProcess != "" {
				existing.SourceProcess = flow.SourceProcess
			}
			if flow.TargetProcess != "" {
				existing.TargetProcess = flow.TargetProcess
			}
			existing.ActiveConnections = flow.ActiveConnections
			existing.TxBPS = flow.TxBPS
			existing.RxBPS = flow.RxBPS
			existing.LastSeen = now
			existing.Observations++
			if flow.TxBPS > existing.PeakTxBPS {
				existing.PeakTxBPS = flow.TxBPS
			}
			if flow.RxBPS > existing.PeakRxBPS {
				existing.PeakRxBPS = flow.RxBPS
			}
			continue
		}
		flow.Observations = 1
		state.Flows[key] = flow
	}

	currentPaths := inferPaths(cfg, sockets, listenerIndex, routes, now)
	for key, path := range currentPaths {
		if existing := state.InferredPaths[key]; existing != nil {
			existing.SourceName = path.SourceName
			existing.SourceZone = path.SourceZone
			existing.SourceSubnet = path.SourceSubnet
			existing.ViaName = path.ViaName
			existing.ViaZone = path.ViaZone
			existing.ViaSubnet = path.ViaSubnet
			existing.TargetName = path.TargetName
			existing.TargetZone = path.TargetZone
			existing.TargetSubnet = path.TargetSubnet
			existing.ActiveConnections = path.ActiveConnections
			existing.TxBPS = path.TxBPS
			existing.LastSeen = now
			existing.Observations++
			continue
		}
		path.Observations = 1
		state.InferredPaths[key] = path
	}
	pruneInferredPaths(state.InferredPaths, maxRetainedInferredPaths)

	flows := make([]FlowRecord, 0, len(state.Flows))
	for _, flow := range state.Flows {
		flows = append(flows, *flow)
	}
	sort.Slice(flows, func(i, j int) bool { return flows[i].Key < flows[j].Key })
	paths := make([]InferredPathRecord, 0, len(state.InferredPaths))
	for _, path := range state.InferredPaths {
		paths = append(paths, *path)
	}
	sort.Slice(paths, func(i, j int) bool { return paths[i].Key < paths[j].Key })

	return Snapshot{
		Host: HostSnapshot{
			ID:         cfg.HostID,
			Name:       cfg.HostName,
			Zone:       hostZone,
			IPs:        ips,
			Interfaces: interfaces,
			System:     collectSystemSnapshot(),
			Extended:   state.ExtendedSystem,
			Disks:      collectDiskVolumes(),
			LastSeen:   now,
		},
		Gateways:      gateways,
		Listeners:     listeners,
		Flows:         flows,
		InferredPaths: paths,
		Discovery:     discovery,
		Day:           day,
		Observed:      now,
		Version:       version,
	}, nil
}

func disableDiscoveryState(cfg DiscoveryConfig, state *AgentState, now time.Time) DiscoverySnapshot {
	snapshot := DiscoverySnapshot{
		Enabled:    false,
		Vantage:    cfg.Vantage,
		ObservedAt: now.UTC(),
	}
	if state == nil {
		return snapshot
	}
	state.Discovery = snapshot
	state.LastDiscoveryAt = time.Time{}
	state.DiscoveryConfigFingerprint = discoveryConfigFingerprint(cfg)
	return snapshot
}

func extendedSystemCollectionDue(state *AgentState, now time.Time, force bool) bool {
	if force || state.LastExtendedSystemAt.IsZero() || now.Before(state.LastExtendedSystemAt) {
		return true
	}
	return !now.Before(state.LastExtendedSystemAt.Add(defaultExtendedSystemIntervalSeconds * time.Second))
}

func discoveryCollectionDue(cfg DiscoveryConfig, state *AgentState, now time.Time, force bool) bool {
	if !cfg.Enabled {
		return false
	}
	if force || state.LastDiscoveryAt.IsZero() || state.Discovery.ObservedAt.IsZero() {
		return true
	}
	if state.DiscoveryConfigFingerprint != discoveryConfigFingerprint(cfg) {
		return true
	}
	if state.Discovery.Vantage != cfg.Vantage || now.Before(state.LastDiscoveryAt) {
		return true
	}
	interval := time.Duration(cfg.IntervalSeconds) * time.Second
	if interval <= 0 {
		interval = time.Duration(defaultDiscoveryIntervalSeconds) * time.Second
	}
	return !now.Before(state.LastDiscoveryAt.Add(interval))
}

func discoveryConfigFingerprint(cfg DiscoveryConfig) string {
	cfg = normalizeDiscoveryConfig(cfg)
	data, err := json.Marshal(cfg)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func resolvedHostZone(cfg CompiledConfig, ips []string) string {
	if zone := strings.TrimSpace(cfg.Zone); zone != "" && !strings.EqualFold(zone, "auto") {
		return normalizeConfiguredZone(zone)
	}
	hasInternal := false
	hasExternal := false
	for _, ip := range ips {
		switch classifyIP(cfg.localNets, ip) {
		case "internal":
			hasInternal = true
		case "external":
			hasExternal = true
		}
	}
	if hasInternal && hasExternal {
		return "mixed"
	}
	if hasExternal {
		return "external"
	}
	return "internal"
}

func resolvedHostZoneFromInterfaces(cfg CompiledConfig, interfaces []NetworkInterfaceSnapshot, configuredIPs []string) string {
	if zone := strings.TrimSpace(cfg.Zone); zone != "" && !strings.EqualFold(zone, "auto") {
		return normalizeConfiguredZone(zone)
	}
	placementIPs := append([]string{}, configuredIPs...)
	for _, networkInterface := range interfaces {
		virtual := isVirtualPlacementInterface(networkInterface.Name)
		for _, address := range networkInterface.Addresses {
			if virtual && classifyIP(cfg.localNets, address.IP) == "external" {
				continue
			}
			placementIPs = append(placementIPs, address.IP)
		}
	}
	return resolvedHostZone(cfg, uniqueStrings(placementIPs))
}

func isVirtualPlacementInterface(name string) bool {
	normalized := strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range []string{
		"br-", "cni", "docker", "flannel", "kube", "podman", "tap", "tun", "veth", "virbr", "weave", "wg",
	} {
		if strings.HasPrefix(normalized, prefix) {
			return true
		}
	}
	for _, fragment := range []string{
		"default switch", "hamachi", "hyper-v", "loopback", "openvpn", "tailscale",
		"virtualbox", "vethernet", "vmware", "vpn", "wireguard", "wintun", "wsl", "zerotier",
	} {
		if strings.Contains(normalized, fragment) {
			return true
		}
	}
	return false
}

func configuredLocalIPs(cfg CompiledConfig) []string {
	var ips []string
	for _, host := range cfg.KnownHosts {
		if host.ID == cfg.HostID || host.Name == cfg.HostName {
			ips = append(ips, host.IPs...)
		}
	}
	return ips
}

func collectListeners() ([]Listener, error) {
	if runtime.GOOS == "windows" {
		return collectWindowsListeners()
	}
	out, err := commandOutput("ss", "-Hlnptu")
	if err != nil {
		return nil, err
	}
	var listeners []Listener
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		proto := normalizeProtocol(fields[0])
		if proto == "" {
			continue
		}
		endpoints := endpointsFromFields(fields)
		if len(endpoints) == 0 {
			continue
		}
		process, pid := parseProcess(line)
		listeners = append(listeners, Listener{
			Protocol:    proto,
			BindIP:      endpoints[0].IP,
			Port:        endpoints[0].Port,
			ProcessName: process,
			PID:         pid,
		})
	}
	return deduplicateListeners(listeners), nil
}

func deduplicateListeners(listeners []Listener) []Listener {
	byKey := make(map[string]Listener, len(listeners))
	for _, listener := range listeners {
		key := fmt.Sprintf("%s\x00%s\x00%d\x00%s", listener.Protocol, listener.BindIP, listener.Port, listener.ProcessName)
		existing, ok := byKey[key]
		if !ok || existing.PID == 0 || (listener.PID > 0 && listener.PID < existing.PID) {
			byKey[key] = listener
		}
	}

	unique := make([]Listener, 0, len(byKey))
	for _, listener := range byKey {
		unique = append(unique, listener)
	}
	sort.Slice(unique, func(i, j int) bool {
		if unique[i].Protocol != unique[j].Protocol {
			return unique[i].Protocol < unique[j].Protocol
		}
		if unique[i].Port != unique[j].Port {
			return unique[i].Port < unique[j].Port
		}
		if unique[i].BindIP != unique[j].BindIP {
			return unique[i].BindIP < unique[j].BindIP
		}
		return unique[i].ProcessName < unique[j].ProcessName
	})
	return unique
}

func collectSockets() ([]SocketRow, error) {
	if runtime.GOOS == "windows" {
		return collectWindowsSockets()
	}
	tcpOut, err := commandOutput("ss", "-Hntpi", "state", "connected")
	if err != nil {
		return nil, err
	}
	udpOut, err := commandOutput("ss", "-Hnup")
	if err != nil {
		return nil, err
	}

	sockets := parseSocketsOutput(tcpOut, "tcp")
	sockets = append(sockets, parseSocketsOutput(udpOut, "udp")...)
	return sockets, nil
}

func parseSocketsOutput(out, protocol string) []SocketRow {
	var sockets []SocketRow
	for _, raw := range strings.Split(out, "\n") {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t') {
			if len(sockets) > 0 {
				parseSocketInfo(raw, &sockets[len(sockets)-1])
			}
			continue
		}

		fields := strings.Fields(raw)
		endpoints := endpointsFromFields(fields)
		if len(endpoints) < 2 {
			continue
		}
		process, pid := parseProcess(raw)
		sock := SocketRow{
			Protocol:    protocol,
			State:       strings.ToUpper(fields[0]),
			LocalIP:     endpoints[0].IP,
			LocalPort:   endpoints[0].Port,
			RemoteIP:    endpoints[1].IP,
			RemotePort:  endpoints[1].Port,
			ProcessName: process,
			PID:         pid,
		}
		parseSocketInfo(raw, &sock)
		sockets = append(sockets, sock)
	}
	return sockets
}

func collectWindowsListeners() ([]Listener, error) {
	out, err := windowsPowerShell(`
$processes = @{}
Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $processes[[string]$_.Id] = $_.ProcessName }
$items = @()
$items += @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
  [PSCustomObject]@{
    Protocol = 'tcp'; LocalAddress = [string]$_.LocalAddress; LocalPort = [int]$_.LocalPort
    OwningProcess = [int]$_.OwningProcess; ProcessName = [string]$processes[[string]$_.OwningProcess]
  }
})
$items += @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
  [PSCustomObject]@{
    Protocol = 'udp'; LocalAddress = [string]$_.LocalAddress; LocalPort = [int]$_.LocalPort
    OwningProcess = [int]$_.OwningProcess; ProcessName = [string]$processes[[string]$_.OwningProcess]
  }
})
if ($items.Count -eq 0) { '[]' } else { $items | ConvertTo-Json -Compress }
`)
	if err != nil {
		return nil, err
	}
	return parseWindowsListenersJSON(out)
}

func collectWindowsSockets() ([]SocketRow, error) {
	out, err := windowsPowerShell(`
$processes = @{}
Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $processes[[string]$_.Id] = $_.ProcessName }
$items = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | ForEach-Object {
  [PSCustomObject]@{
    Protocol = 'tcp'; State = [string]$_.State; LocalAddress = [string]$_.LocalAddress; LocalPort = [int]$_.LocalPort
    RemoteAddress = [string]$_.RemoteAddress; RemotePort = [int]$_.RemotePort
    OwningProcess = [int]$_.OwningProcess; ProcessName = [string]$processes[[string]$_.OwningProcess]
  }
})
if ($items.Count -eq 0) { '[]' } else { $items | ConvertTo-Json -Compress }
`)
	if err != nil {
		return nil, err
	}
	return parseWindowsSocketsJSON(out)
}

func windowsPowerShell(script string) (string, error) {
	prefix := `[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding; `
	return commandOutput("powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", prefix+script)
}

func parseWindowsListenersJSON(out string) ([]Listener, error) {
	var rows []windowsListenerRow
	if err := decodeWindowsJSONArray(out, &rows); err != nil {
		return nil, err
	}
	listeners := make([]Listener, 0, len(rows))
	for _, row := range rows {
		protocol := normalizeProtocol(row.Protocol)
		bindIP := normalizeIP(row.LocalAddress)
		if protocol == "" || row.LocalPort <= 0 || row.LocalPort > 65535 || net.ParseIP(bindIP) == nil {
			continue
		}
		listeners = append(listeners, Listener{
			Protocol: protocol, BindIP: bindIP, Port: row.LocalPort,
			ProcessName: strings.TrimSpace(row.ProcessName), PID: row.OwningProcess,
		})
	}
	return deduplicateListeners(listeners), nil
}

func parseWindowsSocketsJSON(out string) ([]SocketRow, error) {
	var rows []windowsSocketRow
	if err := decodeWindowsJSONArray(out, &rows); err != nil {
		return nil, err
	}
	sockets := make([]SocketRow, 0, len(rows))
	for _, row := range rows {
		protocol := normalizeProtocol(row.Protocol)
		localIP := normalizeIP(row.LocalAddress)
		remoteIP := normalizeIP(row.RemoteAddress)
		if protocol == "" || row.LocalPort <= 0 || row.LocalPort > 65535 || row.RemotePort <= 0 || row.RemotePort > 65535 ||
			net.ParseIP(localIP) == nil || net.ParseIP(remoteIP) == nil || remoteIP == "0.0.0.0" {
			continue
		}
		sockets = append(sockets, SocketRow{
			Protocol: protocol, State: strings.ToUpper(strings.TrimSpace(row.State)),
			LocalIP: localIP, LocalPort: row.LocalPort, RemoteIP: remoteIP, RemotePort: row.RemotePort,
			ProcessName: strings.TrimSpace(row.ProcessName), PID: row.OwningProcess,
		})
	}
	return sockets, nil
}

func collectRoutes() ([]RouteInfo, error) {
	if runtime.GOOS == "windows" {
		return collectWindowsRoutes()
	}
	out, err := commandOutput("ip", "-j", "route", "show")
	routeErr := err
	if err == nil {
		if routes, parseErr := parseLinuxRoutesJSON(out); parseErr == nil {
			return routes, nil
		} else {
			routeErr = parseErr
		}
	}
	textOutput, textErr := commandOutput("ip", "route", "show")
	if textErr != nil {
		return nil, routeErr
	}
	return parseLinuxRoutesText(textOutput)
}

func collectWindowsRoutes() ([]RouteInfo, error) {
	out, err := windowsPowerShell(`
$routes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } |
  Select-Object DestinationPrefix, NextHop, InterfaceAlias, RouteMetric)
if ($routes.Count -eq 0) { '[]' } else { $routes | ConvertTo-Json -Compress }
`)
	if err != nil {
		return nil, err
	}
	var rows []windowsRouteRow
	if err := decodeWindowsJSONArray(out, &rows); err != nil {
		return nil, err
	}
	routes := make([]RouteInfo, 0, len(rows))
	for _, row := range rows {
		if route, ok := makeRouteInfo(row.DestinationPrefix, row.NextHop, row.InterfaceAlias, row.RouteMetric); ok {
			routes = append(routes, route)
		}
	}
	return sortRoutes(routes), nil
}

func parseLinuxRoutesJSON(out string) ([]RouteInfo, error) {
	var rows []linuxRouteRow
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		return nil, err
	}
	routes := make([]RouteInfo, 0, len(rows))
	for _, row := range rows {
		if route, ok := makeRouteInfo(row.Destination, row.Gateway, row.Interface, row.Metric); ok {
			routes = append(routes, route)
		}
	}
	return sortRoutes(routes), nil
}

func parseLinuxRoutesText(out string) ([]RouteInfo, error) {
	var routes []RouteInfo
	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		destination := fields[0]
		gateway := ""
		device := ""
		metric := 0
		for index := 1; index < len(fields); index++ {
			switch fields[index] {
			case "via":
				if index+1 < len(fields) {
					gateway = fields[index+1]
				}
			case "dev":
				if index+1 < len(fields) {
					device = fields[index+1]
				}
			case "metric":
				if index+1 < len(fields) {
					metric, _ = strconv.Atoi(fields[index+1])
				}
			}
		}
		if route, ok := makeRouteInfo(destination, gateway, device, metric); ok {
			routes = append(routes, route)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return sortRoutes(routes), nil
}

func makeRouteInfo(destination, gateway, device string, metric int) (RouteInfo, bool) {
	destination = strings.TrimSpace(destination)
	if destination == "" || destination == "default" {
		destination = "0.0.0.0/0"
	}
	_, network, err := net.ParseCIDR(destination)
	if err != nil {
		return RouteInfo{}, false
	}
	gateway = normalizeIP(gateway)
	if gateway == "" || gateway == "0.0.0.0" || net.ParseIP(gateway) == nil {
		return RouteInfo{}, false
	}
	return RouteInfo{Destination: network, Gateway: gateway, Interface: strings.TrimSpace(device), Metric: metric}, true
}

func sortRoutes(routes []RouteInfo) []RouteInfo {
	sort.Slice(routes, func(i, j int) bool {
		leftPrefix, _ := routes[i].Destination.Mask.Size()
		rightPrefix, _ := routes[j].Destination.Mask.Size()
		if leftPrefix != rightPrefix {
			return leftPrefix > rightPrefix
		}
		if routes[i].Metric != routes[j].Metric {
			return routes[i].Metric < routes[j].Metric
		}
		if routes[i].Gateway != routes[j].Gateway {
			return routes[i].Gateway < routes[j].Gateway
		}
		return routes[i].Interface < routes[j].Interface
	})
	return routes
}

func gatewayForDestination(routes []RouteInfo, destination string) RouteInfo {
	ip := net.ParseIP(destination)
	if ip == nil {
		return RouteInfo{}
	}
	for _, route := range routes {
		if route.Destination != nil && route.Destination.Contains(ip) {
			return route
		}
	}
	return RouteInfo{}
}

func gatewayObservations(cfg CompiledConfig, interfaces []NetworkInterfaceSnapshot, routes []RouteInfo) []GatewayObservation {
	observations := make([]GatewayObservation, 0, len(routes))
	seen := map[string]bool{}
	for _, route := range routes {
		if route.Gateway == "" || route.Destination == nil {
			continue
		}
		_, name, zone, configuredSubnet := nodeForIP(cfg, route.Gateway, false)
		subnet := gatewaySubnetForInterface(interfaces, route.Interface, route.Gateway)
		if subnet == "" {
			subnet = configuredSubnet
		}
		observation := GatewayObservation{
			IP:                route.Gateway,
			Name:              name,
			Zone:              zone,
			Subnet:            subnet,
			Interface:         route.Interface,
			DestinationSubnet: route.Destination.String(),
			RouteMetric:       route.Metric,
		}
		key := strings.Join([]string{
			observation.IP,
			observation.Interface,
			observation.Subnet,
			observation.DestinationSubnet,
			strconv.Itoa(observation.RouteMetric),
		}, "|")
		if seen[key] {
			continue
		}
		seen[key] = true
		observations = append(observations, observation)
	}
	sort.Slice(observations, func(i, j int) bool {
		if observations[i].IP != observations[j].IP {
			return observations[i].IP < observations[j].IP
		}
		if observations[i].RouteMetric != observations[j].RouteMetric {
			return observations[i].RouteMetric < observations[j].RouteMetric
		}
		if observations[i].DestinationSubnet != observations[j].DestinationSubnet {
			return observations[i].DestinationSubnet < observations[j].DestinationSubnet
		}
		return observations[i].Interface < observations[j].Interface
	})
	return observations
}

func gatewaySubnetForInterface(interfaces []NetworkInterfaceSnapshot, interfaceName, gatewayIP string) string {
	ip := net.ParseIP(gatewayIP)
	if ip == nil {
		return ""
	}
	for _, networkInterface := range interfaces {
		if interfaceName != "" && networkInterface.Name != interfaceName {
			continue
		}
		for _, address := range networkInterface.Addresses {
			_, network, err := net.ParseCIDR(address.CIDR)
			if err == nil && network.Contains(ip) {
				return network.String()
			}
		}
	}
	return ""
}

func decodeWindowsJSONArray(out string, target any) error {
	data := bytes.TrimSpace([]byte(out))
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if len(data) == 0 {
		return errors.New("PowerShell returned no JSON data")
	}
	if data[0] == '{' {
		data = append([]byte{'['}, append(data, ']')...)
	}
	return json.Unmarshal(data, target)
}

func applySocketRates(state *AgentState, sockets []SocketRow, now time.Time) {
	previous := state.SocketCounters
	next := make(map[string]SocketCounter, len(sockets))
	for i := range sockets {
		sock := &sockets[i]
		if !sock.HasBytesTx && !sock.HasBytesRx {
			continue
		}

		key := socketCounterKey(*sock)
		if counter, ok := previous[key]; ok {
			seconds := now.Sub(counter.ObservedAt).Seconds()
			if seconds > 0 && sock.HasBytesTx && counter.HasBytesSent && sock.BytesSent >= counter.BytesSent {
				sock.TxBPS = byteDeltaBPS(sock.BytesSent-counter.BytesSent, seconds)
			}
			if seconds > 0 && sock.HasBytesRx && counter.HasBytesReceive && sock.BytesRecv >= counter.BytesReceived {
				sock.RxBPS = byteDeltaBPS(sock.BytesRecv-counter.BytesReceived, seconds)
			}
		}
		next[key] = SocketCounter{
			BytesSent:       sock.BytesSent,
			BytesReceived:   sock.BytesRecv,
			HasBytesSent:    sock.HasBytesTx,
			HasBytesReceive: sock.HasBytesRx,
			ObservedAt:      now,
		}
	}
	state.SocketCounters = next
}

func socketCounterKey(sock SocketRow) string {
	return strings.Join([]string{
		sock.Protocol,
		sock.LocalIP,
		strconv.Itoa(sock.LocalPort),
		sock.RemoteIP,
		strconv.Itoa(sock.RemotePort),
	}, "|")
}

func byteDeltaBPS(bytes int64, seconds float64) int64 {
	if bytes <= 0 || seconds <= 0 {
		return 0
	}
	return int64(float64(bytes) * 8 / seconds)
}

func socketToFlow(cfg CompiledConfig, sock SocketRow, listeners map[string]Listener, routes []RouteInfo, now time.Time) *FlowRecord {
	protocol := sock.Protocol
	if protocol == "" {
		protocol = "tcp"
	}

	localListener, inbound := listeners[listenerKey(protocol, sock.LocalPort)]
	sourceIP := sock.LocalIP
	targetIP := sock.RemoteIP
	targetPort := sock.RemotePort
	sourceProcess := sock.ProcessName
	targetProcess := ""
	forwardBPS := sock.TxBPS
	reverseBPS := sock.RxBPS
	if inbound {
		sourceIP = sock.RemoteIP
		targetIP = sock.LocalIP
		targetPort = sock.LocalPort
		sourceProcess = ""
		targetProcess = localListener.ProcessName
		if targetProcess == "" {
			targetProcess = sock.ProcessName
		}
		forwardBPS = sock.RxBPS
		reverseBPS = sock.TxBPS
	}

	sourceID, sourceName, sourceZone, sourceSubnet := nodeForIP(cfg, sourceIP, sourceIP == sock.LocalIP)
	targetID, targetName, targetZone, targetSubnet := nodeForIP(cfg, targetIP, targetIP == sock.LocalIP)
	localZone := fallbackZone(cfg.hostZone, resolvedHostZone(cfg, []string{sock.LocalIP}))
	if inbound {
		targetID = cfg.HostID
		targetName = cfg.HostName
		targetZone = localZone
		targetSubnet = subnetForIP(cfg.localNets, targetIP)
	} else {
		sourceID = cfg.HostID
		sourceName = cfg.HostName
		sourceZone = localZone
		sourceSubnet = subnetForIP(cfg.localNets, sourceIP)
	}
	if sourceID == "" || targetID == "" || targetPort == 0 {
		return nil
	}

	gatewayName := ""
	gatewayIP := ""
	gatewayZone := ""
	gatewaySubnet := ""
	gatewayInterface := ""
	if !inbound {
		if route := gatewayForDestination(routes, targetIP); route.Gateway != "" {
			gatewayID, name, zone, subnet := nodeForIP(cfg, route.Gateway, false)
			if gatewayID != "" && gatewayID != sourceID && gatewayID != targetID && route.Gateway != sourceIP && route.Gateway != targetIP {
				gatewayName = name
				gatewayIP = route.Gateway
				gatewayZone = zone
				gatewaySubnet = subnet
				gatewayInterface = route.Interface
			}
		}
	}

	key := flowKey(sourceID, targetID, protocol, targetPort, sourceProcess)

	return &FlowRecord{
		Key:                 key,
		SourceID:            sourceID,
		SourceName:          sourceName,
		SourceIP:            sourceIP,
		SourceZone:          sourceZone,
		SourceSubnet:        sourceSubnet,
		SourceCompanyPublic: isCompanyPublicIP(cfg, sourceIP),
		TargetID:            targetID,
		TargetName:          targetName,
		TargetIP:            targetIP,
		TargetZone:          targetZone,
		TargetSubnet:        targetSubnet,
		TargetCompanyPublic: isCompanyPublicIP(cfg, targetIP),
		GatewayName:         gatewayName,
		GatewayIP:           gatewayIP,
		GatewayZone:         gatewayZone,
		GatewaySubnet:       gatewaySubnet,
		GatewayInterface:    gatewayInterface,
		Protocol:            protocol,
		TargetPort:          targetPort,
		SourceProcess:       sourceProcess,
		TargetProcess:       targetProcess,
		SourceLocal:         !inbound,
		TargetLocal:         inbound,
		SourceKind:          "kernel_socket",
		ActiveConnections:   activeConnectionCount(sock),
		TxBPS:               forwardBPS,
		RxBPS:               reverseBPS,
		PeakTxBPS:           forwardBPS,
		PeakRxBPS:           reverseBPS,
		FirstSeen:           now,
		LastSeen:            now,
	}
}

func inferPaths(cfg CompiledConfig, sockets []SocketRow, listeners map[string]Listener, routes []RouteInfo, now time.Time) map[string]*InferredPathRecord {
	result := map[string]*InferredPathRecord{}
	if cfg.PathInference.Enabled != nil && !*cfg.PathInference.Enabled {
		return result
	}
	maxPaths := cfg.PathInference.MaxPathsPerSnapshot
	if maxPaths <= 0 {
		maxPaths = defaultMaxInferredPathsPerSnapshot
	}

	type flowGroup map[string]*FlowRecord
	inboundByOwner := map[string]flowGroup{}
	outboundByOwner := map[string]flowGroup{}
	ownerNames := map[string]string{}

	for _, sock := range sockets {
		if !shouldCaptureSocket(cfg, sock, listeners) || activeConnectionCount(sock) == 0 {
			continue
		}
		flow := socketToFlow(cfg, sock, listeners, routes, now)
		if flow == nil {
			continue
		}
		_, inbound := listeners[listenerKey(flow.Protocol, sock.LocalPort)]
		processName := flow.SourceProcess
		if inbound {
			processName = flow.TargetProcess
		}
		owner := pathOwnerKey(processName, sock.PID)
		if owner == "" {
			continue
		}
		ownerNames[owner] = processName
		target := outboundByOwner
		if inbound {
			target = inboundByOwner
		}
		if target[owner] == nil {
			target[owner] = flowGroup{}
		}
		mergeCurrentFlow(target[owner], flow)
	}

	var candidates []*InferredPathRecord
	for owner, inboundFlows := range inboundByOwner {
		outboundFlows := outboundByOwner[owner]
		if len(outboundFlows) == 0 {
			continue
		}
		for _, inbound := range inboundFlows {
			for _, outbound := range outboundFlows {
				if inbound.SourceID == outbound.TargetID || inbound.SourceID == cfg.HostID || outbound.TargetID == cfg.HostID {
					continue
				}
				processName := ownerNames[owner]
				key := strings.Join([]string{
					inbound.SourceID,
					cfg.HostID,
					outbound.TargetID,
					inbound.Protocol,
					strconv.Itoa(inbound.TargetPort),
					outbound.Protocol,
					strconv.Itoa(outbound.TargetPort),
					processName,
				}, "|")
				sum := sha256.Sum256([]byte(key))
				viaSubnet := inbound.TargetSubnet
				if viaSubnet == "" {
					viaSubnet = outbound.SourceSubnet
				}
				confidence := "same_process"
				if strings.HasPrefix(owner, "pid:") {
					confidence = "same_pid"
				}
				candidates = append(candidates, &InferredPathRecord{
					Key:               key,
					PathID:            fmt.Sprintf("%x", sum[:8]),
					SourceID:          inbound.SourceID,
					SourceName:        inbound.SourceName,
					SourceIP:          inbound.SourceIP,
					SourceZone:        inbound.SourceZone,
					SourceSubnet:      inbound.SourceSubnet,
					ViaID:             cfg.HostID,
					ViaName:           cfg.HostName,
					ViaIngressIP:      inbound.TargetIP,
					ViaEgressIP:       outbound.SourceIP,
					ViaZone:           fallbackZone(cfg.hostZone, inbound.TargetZone),
					ViaSubnet:         viaSubnet,
					TargetID:          outbound.TargetID,
					TargetName:        outbound.TargetName,
					TargetIP:          outbound.TargetIP,
					TargetZone:        outbound.TargetZone,
					TargetSubnet:      outbound.TargetSubnet,
					ProcessName:       processName,
					MatchConfidence:   confidence,
					IngressProtocol:   inbound.Protocol,
					IngressPort:       inbound.TargetPort,
					EgressProtocol:    outbound.Protocol,
					EgressPort:        outbound.TargetPort,
					ActiveConnections: minInt(inbound.ActiveConnections, outbound.ActiveConnections),
					TxBPS:             outbound.TxBPS,
					FirstSeen:         now,
					LastSeen:          now,
				})
			}
		}
	}

	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Key < candidates[j].Key })
	if len(candidates) > maxPaths {
		candidates = candidates[:maxPaths]
	}
	for _, candidate := range candidates {
		if existing := result[candidate.Key]; existing != nil {
			existing.ActiveConnections += candidate.ActiveConnections
			existing.TxBPS += candidate.TxBPS
			continue
		}
		result[candidate.Key] = candidate
	}
	return result
}

func pathOwnerKey(processName string, pid int) string {
	processName = strings.TrimSpace(processName)
	if processName == "" {
		return ""
	}
	if pid > 0 {
		return "pid:" + strconv.Itoa(pid)
	}
	return "process:" + processName
}

func mergeCurrentFlow(group map[string]*FlowRecord, flow *FlowRecord) {
	if existing := group[flow.Key]; existing != nil {
		existing.ActiveConnections += flow.ActiveConnections
		existing.TxBPS += flow.TxBPS
		existing.RxBPS += flow.RxBPS
		return
	}
	copy := *flow
	group[flow.Key] = &copy
}

func pruneInferredPaths(paths map[string]*InferredPathRecord, limit int) {
	if limit <= 0 || len(paths) <= limit {
		return
	}
	items := make([]*InferredPathRecord, 0, len(paths))
	for _, path := range paths {
		items = append(items, path)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].LastSeen.Equal(items[j].LastSeen) {
			return items[i].Key < items[j].Key
		}
		return items[i].LastSeen.Before(items[j].LastSeen)
	})
	for _, path := range items[:len(items)-limit] {
		delete(paths, path.Key)
	}
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func activeConnectionCount(sock SocketRow) int {
	if normalizeProtocol(sock.Protocol) != "tcp" {
		return 1
	}
	switch strings.ToUpper(strings.TrimSpace(sock.State)) {
	case "", "ESTAB", "ESTABLISHED":
		return 1
	default:
		return 0
	}
}

func keepSocket(cfg CompiledConfig, sock SocketRow) bool {
	if inAnyNet(cfg.excludeNets, sock.LocalIP) || inAnyNet(cfg.excludeNets, sock.RemoteIP) {
		return false
	}
	switch strings.ToLower(cfg.FlowFilter.Mode) {
	case "off", "all":
		return true
	case "either":
		return inAnyNet(cfg.includeNets, sock.LocalIP) || inAnyNet(cfg.includeNets, sock.RemoteIP)
	case "peer", "remote":
		return inAnyNet(cfg.includeNets, sock.RemoteIP)
	default:
		return inAnyNet(cfg.includeNets, sock.RemoteIP)
	}
}

func shouldCaptureSocket(cfg CompiledConfig, sock SocketRow, _ map[string]Listener) bool {
	if !keepSocket(cfg, sock) {
		return false
	}
	if classifyIP(cfg.localNets, sock.RemoteIP) != "external" {
		return true
	}
	return isManagedExternalIP(cfg, sock.RemoteIP)
}

func pruneSuppressedFlows(cfg CompiledConfig, flows map[string]*FlowRecord) {
	for key, flow := range flows {
		if flow == nil || !shouldSuppressUnmanagedExternalFlow(cfg, *flow) {
			continue
		}
		delete(flows, key)
	}
}

func shouldSuppressUnmanagedExternalFlow(cfg CompiledConfig, flow FlowRecord) bool {
	if flow.SourceID != cfg.HostID &&
		flow.SourceZone == "external" &&
		!flow.SourceCompanyPublic &&
		!isManagedExternalIP(cfg, flow.SourceIP) {
		return true
	}
	return flow.TargetID != cfg.HostID &&
		flow.TargetZone == "external" &&
		!flow.TargetCompanyPublic &&
		!isManagedExternalIP(cfg, flow.TargetIP)
}

type addressResolver interface {
	LookupAddr(context.Context, string) ([]string, error)
}

type hostnameLookupResult struct {
	ip   string
	name string
}

func resolvePeerHostnames(cfg CompiledConfig, state *AgentState, sockets []SocketRow, now time.Time, resolver addressResolver) map[string]string {
	resolved := map[string]string{}
	if cfg.ReverseDNS.Enabled != nil && !*cfg.ReverseDNS.Enabled {
		return resolved
	}
	if state.HostnameCache == nil {
		state.HostnameCache = map[string]HostnameCacheEntry{}
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	successTTL := time.Duration(cfg.ReverseDNS.SuccessTTLSeconds) * time.Second
	if successTTL <= 0 {
		successTTL = time.Duration(defaultReverseDNSSuccessTTLSeconds) * time.Second
	}
	failureTTL := time.Duration(cfg.ReverseDNS.FailureTTLSeconds) * time.Second
	if failureTTL <= 0 {
		failureTTL = time.Duration(defaultReverseDNSFailureTTLSeconds) * time.Second
	}
	lookupTimeout := time.Duration(cfg.ReverseDNS.TimeoutMilliseconds) * time.Millisecond
	if lookupTimeout <= 0 {
		lookupTimeout = time.Duration(defaultReverseDNSTimeoutMilliseconds) * time.Millisecond
	}
	maxLookups := cfg.ReverseDNS.MaxLookupsPerCycle
	if maxLookups <= 0 {
		maxLookups = defaultReverseDNSMaxLookupsPerCycle
	}

	candidateSet := map[string]struct{}{}
	for _, sock := range sockets {
		if !keepSocket(cfg, sock) {
			continue
		}
		ip := normalizeIP(sock.RemoteIP)
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.IsUnspecified() || parsed.IsLoopback() || parsed.IsMulticast() {
			continue
		}
		if _, known := cfg.knownByIP[ip]; known {
			continue
		}

		entry, cached := state.HostnameCache[ip]
		if entry.Name != "" {
			resolved[ip] = entry.Name
		}
		ttl := failureTTL
		if entry.Name != "" {
			ttl = successTTL
		}
		age := now.Sub(entry.CheckedAt)
		if cached && age >= 0 && age < ttl {
			continue
		}
		candidateSet[ip] = struct{}{}
	}

	candidates := make([]string, 0, len(candidateSet))
	for ip := range candidateSet {
		candidates = append(candidates, ip)
	}
	sort.Strings(candidates)
	if len(candidates) > maxLookups {
		candidates = candidates[:maxLookups]
	}

	results := make(chan hostnameLookupResult, len(candidates))
	semaphore := make(chan struct{}, maxConcurrentReverseDNSLookups)
	var wg sync.WaitGroup
	for _, ip := range candidates {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
			defer cancel()
			names, _ := resolver.LookupAddr(ctx, ip)
			results <- hostnameLookupResult{ip: ip, name: selectResolvedHostname(names)}
		}(ip)
	}
	wg.Wait()
	close(results)

	for result := range results {
		entry := state.HostnameCache[result.ip]
		if result.name != "" {
			entry.Name = result.name
		}
		entry.CheckedAt = now
		state.HostnameCache[result.ip] = entry
		if entry.Name != "" {
			resolved[result.ip] = entry.Name
		}
	}

	pruneHostnameCache(state.HostnameCache, maxHostnameCacheEntries)
	return resolved
}

func selectResolvedHostname(names []string) string {
	cleaned := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if name == "" || net.ParseIP(name) != nil {
			continue
		}
		cleaned = append(cleaned, name)
	}
	cleaned = uniqueStrings(cleaned)
	sort.Strings(cleaned)
	if len(cleaned) == 0 {
		return ""
	}
	return cleaned[0]
}

func resolveAutomaticHostName(cfg CompiledConfig, state *AgentState, interfaces []NetworkInterfaceSnapshot, now time.Time, resolver addressResolver) string {
	if !cfg.autoHostName || (cfg.ReverseDNS.Enabled != nil && !*cfg.ReverseDNS.Enabled) {
		return cfg.HostName
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if state.HostnameCache == nil {
		state.HostnameCache = map[string]HostnameCacheEntry{}
	}

	successTTL := time.Duration(cfg.ReverseDNS.SuccessTTLSeconds) * time.Second
	if successTTL <= 0 {
		successTTL = time.Duration(defaultReverseDNSSuccessTTLSeconds) * time.Second
	}
	failureTTL := time.Duration(cfg.ReverseDNS.FailureTTLSeconds) * time.Second
	if failureTTL <= 0 {
		failureTTL = time.Duration(defaultReverseDNSFailureTTLSeconds) * time.Second
	}
	lookupTimeout := time.Duration(cfg.ReverseDNS.TimeoutMilliseconds) * time.Millisecond
	if lookupTimeout <= 0 {
		lookupTimeout = time.Duration(defaultReverseDNSTimeoutMilliseconds) * time.Millisecond
	}

	var candidates []string
	for _, networkInterface := range interfaces {
		for _, address := range networkInterface.Addresses {
			if ip := net.ParseIP(address.IP); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
				candidates = append(candidates, ip.String())
			}
		}
	}
	for _, ip := range uniqueStrings(candidates) {
		entry, cached := state.HostnameCache[ip]
		ttl := failureTTL
		if entry.Name != "" {
			ttl = successTTL
		}
		if cached && now.Sub(entry.CheckedAt) >= 0 && now.Sub(entry.CheckedAt) < ttl {
			if entry.Name != "" {
				return entry.Name
			}
			continue
		}

		ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
		names, _ := resolver.LookupAddr(ctx, ip)
		cancel()
		entry.Name = selectResolvedHostname(names)
		entry.CheckedAt = now
		state.HostnameCache[ip] = entry
		if entry.Name != "" {
			pruneHostnameCache(state.HostnameCache, maxHostnameCacheEntries)
			return entry.Name
		}
	}
	pruneHostnameCache(state.HostnameCache, maxHostnameCacheEntries)
	return cfg.HostName
}

func pruneHostnameCache(cache map[string]HostnameCacheEntry, limit int) {
	if limit <= 0 || len(cache) <= limit {
		return
	}
	type cacheItem struct {
		ip        string
		checkedAt time.Time
	}
	items := make([]cacheItem, 0, len(cache))
	for ip, entry := range cache {
		items = append(items, cacheItem{ip: ip, checkedAt: entry.CheckedAt})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].checkedAt.Equal(items[j].checkedAt) {
			return items[i].ip < items[j].ip
		}
		return items[i].checkedAt.Before(items[j].checkedAt)
	})
	for _, item := range items[:len(items)-limit] {
		delete(cache, item.ip)
	}
}

func nodeForIP(cfg CompiledConfig, ip string, local bool) (string, string, string, string) {
	zone := classifyIP(cfg.localNets, ip)
	subnet := subnetForIP(cfg.localNets, ip)
	if local {
		return cfg.HostID, cfg.HostName, zone, subnet
	}
	if host, ok := cfg.knownByIP[ip]; ok {
		id := host.ID
		if id == "" {
			id = host.Name
		}
		name := host.Name
		if name == "" {
			name = id
		}
		return id, name, zone, subnet
	}
	name := ip
	if resolved := strings.TrimSpace(cfg.resolvedByIP[ip]); resolved != "" {
		name = resolved
	}
	return "ip:" + ip, name, zone, subnet
}

func loadAgentState(path string) (AgentState, error) {
	state := newAgentState()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return state, nil
		}
		return state, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return state, nil
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, err
	}
	if state.Flows == nil {
		state.Flows = map[string]*FlowRecord{}
	}
	if state.InferredPaths == nil {
		state.InferredPaths = map[string]*InferredPathRecord{}
	}
	if state.SocketCounters == nil {
		state.SocketCounters = map[string]SocketCounter{}
	}
	if state.HostnameCache == nil {
		state.HostnameCache = map[string]HostnameCacheEntry{}
	}
	if state.DiscoverySiteContent == nil {
		state.DiscoverySiteContent = map[string]DiscoverySiteContentState{}
	}
	return state, nil
}

func newAgentState() AgentState {
	return AgentState{
		Day:                  time.Now().UTC().Format("2006-01-02"),
		Flows:                map[string]*FlowRecord{},
		InferredPaths:        map[string]*InferredPathRecord{},
		SocketCounters:       map[string]SocketCounter{},
		HostnameCache:        map[string]HostnameCacheEntry{},
		DiscoverySiteContent: map[string]DiscoverySiteContentState{},
	}
}

func saveAgentState(path string, state AgentState) error {
	return atomicWriteJSON(path, state)
}

func defaultConfigPath() string {
	return filepath.Join(executableDir(), "atlas-agent.json")
}

func defaultAgentStatePath() string {
	return filepath.Join(executableDir(), "atlas-agent-state.json")
}

func resolveDataPath(path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(executableDir(), path)
}

func executableDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

func buildListenerIndex(listeners []Listener) map[string]Listener {
	index := map[string]Listener{}
	for _, l := range listeners {
		index[listenerKey(l.Protocol, l.Port)] = l
	}
	return index
}

func listenerKey(protocol string, port int) string {
	return protocol + "/" + strconv.Itoa(port)
}

func flowBaseKey(sourceID, targetID, protocol string, targetPort int) string {
	return strings.Join([]string{
		sourceID,
		targetID,
		normalizeProtocol(protocol),
		strconv.Itoa(targetPort),
	}, "|")
}

func flowKey(sourceID, targetID, protocol string, targetPort int, sourceProcess string) string {
	return flowBaseKey(sourceID, targetID, protocol, targetPort) + "|" + sourceProcess
}

func commandOutput(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s %s failed: %s", name, strings.Join(args, " "), msg)
	}
	return string(out), nil
}

func collectNetworkInterfaces(localNets, companyPublicNets []NamedNet) ([]NetworkInterfaceSnapshot, error) {
	systemInterfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	interfaces := make([]NetworkInterfaceSnapshot, 0, len(systemInterfaces))
	for _, systemInterface := range systemInterfaces {
		if systemInterface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := systemInterface.Addrs()
		if err != nil {
			continue
		}
		item := NetworkInterfaceSnapshot{
			Name:       systemInterface.Name,
			MACAddress: systemInterface.HardwareAddr.String(),
			MTU:        systemInterface.MTU,
			Flags:      systemInterface.Flags.String(),
		}
		for _, address := range addresses {
			ip, ipnet, err := net.ParseCIDR(address.String())
			if err != nil || !ip.IsGlobalUnicast() {
				continue
			}
			prefix, _ := ipnet.Mask.Size()
			cidr := fmt.Sprintf("%s/%d", ip.String(), prefix)
			item.Addresses = append(item.Addresses, InterfaceAddress{
				IP:            ip.String(),
				CIDR:          cidr,
				Subnet:        ipnet.String(),
				Zone:          classifyIP(localNets, ip.String()),
				CompanyPublic: inAnyNet(companyPublicNets, ip.String()),
			})
		}
		sort.Slice(item.Addresses, func(i, j int) bool {
			return item.Addresses[i].CIDR < item.Addresses[j].CIDR
		})
		if len(item.Addresses) > 0 || item.MACAddress != "" {
			interfaces = append(interfaces, item)
		}
	}
	sort.Slice(interfaces, func(i, j int) bool { return interfaces[i].Name < interfaces[j].Name })
	return interfaces, nil
}

func localSubnetsFromInterfaces(interfaces []NetworkInterfaceSnapshot) []string {
	var subnets []string
	for _, networkInterface := range interfaces {
		for _, address := range networkInterface.Addresses {
			ip := net.ParseIP(address.IP)
			if ip != nil && (ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
				subnets = append(subnets, address.Subnet)
			}
		}
	}
	return uniqueStrings(subnets)
}

func interfaceIPs(interfaces []NetworkInterfaceSnapshot) []string {
	var ips []string
	for _, networkInterface := range interfaces {
		for _, address := range networkInterface.Addresses {
			ips = append(ips, address.IP)
		}
	}
	return uniqueStrings(ips)
}

func collectSystemSnapshot() SystemSnapshot {
	if runtime.GOOS == "windows" {
		return collectWindowsSystemSnapshot()
	}
	system := SystemSnapshot{Architecture: runtime.GOARCH}
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		values := parseKeyValueFile(string(data))
		system.OSName = fallback(values["NAME"], values["ID"])
		system.OSVersion = fallback(values["VERSION"], values["VERSION_ID"])
	}
	if kernel, err := commandOutput("uname", "-r"); err == nil {
		system.Kernel = strings.TrimSpace(kernel)
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		memory := parseMemoryInfo(string(data))
		system.MemoryTotalBytes = memory["MemTotal"]
		system.MemoryAvailableBytes = memory["MemAvailable"]
	}
	return system
}

func collectWindowsSystemSnapshot() SystemSnapshot {
	out, err := windowsPowerShell(`
$os = Get-CimInstance -ClassName Win32_OperatingSystem
[PSCustomObject]@{
  Caption = [string]$os.Caption; Version = [string]$os.Version; BuildNumber = [string]$os.BuildNumber
  TotalVisibleMemorySize = [Int64]$os.TotalVisibleMemorySize; FreePhysicalMemory = [Int64]$os.FreePhysicalMemory
} | ConvertTo-Json -Compress
`)
	if err != nil {
		return SystemSnapshot{OSName: "Windows", Architecture: runtime.GOARCH}
	}
	return parseWindowsSystemJSON(out, runtime.GOARCH)
}

func parseWindowsSystemJSON(out, architecture string) SystemSnapshot {
	system := SystemSnapshot{OSName: "Windows", Architecture: architecture}
	var info windowsSystemInfo
	data := bytes.TrimPrefix(bytes.TrimSpace([]byte(out)), []byte{0xEF, 0xBB, 0xBF})
	if err := json.Unmarshal(data, &info); err != nil {
		return system
	}
	system.OSName = fallback(info.Caption, system.OSName)
	system.OSVersion = info.Version
	if info.BuildNumber != "" {
		system.Kernel = "build " + info.BuildNumber
	}
	system.MemoryTotalBytes = info.TotalVisibleMemorySize * 1024
	system.MemoryAvailableBytes = info.FreePhysicalMemory * 1024
	return system
}

func parseKeyValueFile(data string) map[string]string {
	values := map[string]string{}
	scanner := bufio.NewScanner(strings.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if unquoted, err := strconv.Unquote(value); err == nil {
			value = unquoted
		}
		values[strings.TrimSpace(key)] = value
	}
	return values
}

func parseMemoryInfo(data string) map[string]int64 {
	values := map[string]int64{}
	scanner := bufio.NewScanner(strings.NewReader(data))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		value, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		if len(fields) >= 3 && strings.EqualFold(fields[2], "kB") {
			value *= 1024
		}
		values[strings.TrimSuffix(fields[0], ":")] = value
	}
	return values
}

func collectDiskVolumes() []DiskVolume {
	if runtime.GOOS == "windows" {
		return collectWindowsDiskVolumes()
	}
	out, err := commandOutput("df", "-PTB1")
	if err != nil {
		return nil
	}
	return parseDiskVolumes(out)
}

func collectWindowsDiskVolumes() []DiskVolume {
	out, err := windowsPowerShell(`
$items = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3' | ForEach-Object {
  [PSCustomObject]@{
    DeviceID = [string]$_.DeviceID; FileSystem = [string]$_.FileSystem
    Size = [Int64]$_.Size; FreeSpace = [Int64]$_.FreeSpace
  }
})
if ($items.Count -eq 0) { '[]' } else { $items | ConvertTo-Json -Compress }
`)
	if err != nil {
		return nil
	}
	return parseWindowsDiskVolumesJSON(out)
}

func parseWindowsDiskVolumesJSON(out string) []DiskVolume {
	var disks []windowsDiskInfo
	if err := decodeWindowsJSONArray(out, &disks); err != nil {
		return nil
	}
	volumes := make([]DiskVolume, 0, len(disks))
	for _, disk := range disks {
		if strings.TrimSpace(disk.DeviceID) == "" || disk.Size <= 0 {
			continue
		}
		mountPoint := disk.DeviceID
		if !strings.HasSuffix(mountPoint, `\`) {
			mountPoint += `\`
		}
		volumes = append(volumes, DiskVolume{
			Device: disk.DeviceID, Filesystem: disk.FileSystem, MountPoint: mountPoint,
			TotalBytes: disk.Size, AvailableBytes: disk.FreeSpace,
		})
	}
	sort.Slice(volumes, func(i, j int) bool { return volumes[i].MountPoint < volumes[j].MountPoint })
	return volumes
}

func parseDiskVolumes(out string) []DiskVolume {
	excluded := map[string]bool{
		"autofs": true, "binfmt_misc": true, "cgroup": true, "cgroup2": true,
		"configfs": true, "debugfs": true, "devpts": true, "devtmpfs": true,
		"efivarfs": true, "fusectl": true, "hugetlbfs": true, "mqueue": true,
		"proc": true, "pstore": true, "securityfs": true, "sysfs": true,
		"tmpfs": true, "tracefs": true,
	}
	byMount := map[string]DiskVolume{}
	lines := strings.Split(out, "\n")
	for index, line := range lines {
		if index == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 7 || excluded[fields[1]] {
			continue
		}
		total, errTotal := strconv.ParseInt(fields[2], 10, 64)
		available, errAvailable := strconv.ParseInt(fields[4], 10, 64)
		if errTotal != nil || errAvailable != nil || total <= 0 {
			continue
		}
		mountPoint := strings.Join(fields[6:], " ")
		byMount[mountPoint] = DiskVolume{
			Device:         fields[0],
			Filesystem:     fields[1],
			MountPoint:     mountPoint,
			TotalBytes:     total,
			AvailableBytes: available,
		}
	}
	volumes := make([]DiskVolume, 0, len(byMount))
	for _, volume := range byMount {
		volumes = append(volumes, volume)
	}
	sort.Slice(volumes, func(i, j int) bool { return volumes[i].MountPoint < volumes[j].MountPoint })
	return volumes
}

func endpointsFromFields(fields []string) []Endpoint {
	var endpoints []Endpoint
	for _, field := range fields {
		if endpoint, ok := parseEndpoint(field); ok {
			endpoints = append(endpoints, endpoint)
		}
	}
	return endpoints
}

func parseEndpoint(raw string) (Endpoint, bool) {
	raw = strings.Trim(raw, ",")
	if raw == "" || raw == "*" {
		return Endpoint{}, false
	}
	if strings.HasPrefix(raw, "[") {
		end := strings.LastIndex(raw, "]:")
		if end < 0 {
			return Endpoint{}, false
		}
		host := raw[1:end]
		portText := raw[end+2:]
		port, ok := parsePort(portText)
		if !ok {
			return Endpoint{}, false
		}
		return Endpoint{IP: normalizeIP(host), Port: port}, true
	}
	idx := strings.LastIndex(raw, ":")
	if idx < 0 {
		return Endpoint{}, false
	}
	host := strings.Trim(raw[:idx], "[]")
	portText := raw[idx+1:]
	port, ok := parsePort(portText)
	if !ok {
		return Endpoint{}, false
	}
	host = normalizeIP(host)
	if host != "0.0.0.0" && net.ParseIP(strings.SplitN(host, "%", 2)[0]) == nil {
		return Endpoint{}, false
	}
	return Endpoint{IP: host, Port: port}, true
}

func parsePort(text string) (int, bool) {
	if text == "*" || text == "" {
		return 0, false
	}
	port, err := strconv.Atoi(text)
	if err != nil || port <= 0 || port > 65535 {
		return 0, false
	}
	return port, true
}

func normalizeIP(ip string) string {
	ip = strings.Trim(ip, "[]")
	if idx := strings.LastIndex(ip, "%"); idx >= 0 {
		ip = ip[:idx]
	}
	switch ip {
	case "*", "":
		return "0.0.0.0"
	case "::", "0:0:0:0:0:0:0:0":
		return "0.0.0.0"
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	return parsed.String()
}

func parseProcess(line string) (string, int) {
	match := usersRe.FindStringSubmatch(line)
	if len(match) != 3 {
		return "", 0
	}
	pid, _ := strconv.Atoi(match[2])
	return match[1], pid
}

func parseSocketInfo(line string, sock *SocketRow) {
	if match := sendRateRe.FindStringSubmatch(line); len(match) == 3 {
		sock.TxBPS = parseBPS(match[1], match[2])
	}
	if match := bytesSentRe.FindStringSubmatch(line); len(match) == 2 {
		if value, err := strconv.ParseInt(match[1], 10, 64); err == nil {
			sock.BytesSent = value
			sock.HasBytesTx = true
		}
	} else if match := bytesAckedRe.FindStringSubmatch(line); len(match) == 2 {
		if value, err := strconv.ParseInt(match[1], 10, 64); err == nil {
			sock.BytesSent = value
			sock.HasBytesTx = true
		}
	}
	if match := bytesReceivedRe.FindStringSubmatch(line); len(match) == 2 {
		if value, err := strconv.ParseInt(match[1], 10, 64); err == nil {
			sock.BytesRecv = value
			sock.HasBytesRx = true
		}
	}
}

func parseBPS(value, unit string) int64 {
	f, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0
	}
	switch strings.ToLower(unit) {
	case "kbps":
		f *= 1_000
	case "mbps":
		f *= 1_000_000
	case "gbps":
		f *= 1_000_000_000
	case "tbps":
		f *= 1_000_000_000_000
	}
	return int64(f)
}

func normalizeProtocol(value string) string {
	value = strings.ToLower(value)
	if strings.HasPrefix(value, "tcp") {
		return "tcp"
	}
	if strings.HasPrefix(value, "udp") {
		return "udp"
	}
	return ""
}

func inAnyNet(nets []NamedNet, ipText string) bool {
	ip := net.ParseIP(ipText)
	if ip == nil {
		return false
	}
	for _, named := range nets {
		if named.Net.Contains(ip) {
			return true
		}
	}
	return false
}

func isCompanyPublicNetwork(name string) bool {
	normalized := strings.NewReplacer("_", "-", " ", "-").Replace(strings.ToLower(strings.TrimSpace(name)))
	return normalized == "company-public"
}

func isCompanyPublicIP(cfg CompiledConfig, ipText string) bool {
	return inAnyNet(cfg.companyPublicNets, ipText)
}

func isManagedExternalIP(cfg CompiledConfig, ipText string) bool {
	ip := normalizeIP(ipText)
	if ip == "" {
		return false
	}
	if isCompanyPublicIP(cfg, ip) {
		return true
	}
	_, known := cfg.knownByIP[ip]
	return known
}

func classifyIP(localNets []NamedNet, ipText string) string {
	ip := net.ParseIP(ipText)
	if ip == nil {
		return "external"
	}
	if inAnyNet(localNets, ipText) || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return "internal"
	}
	return "external"
}

func subnetForIP(localNets []NamedNet, ipText string) string {
	ip := net.ParseIP(ipText)
	if ip == nil {
		return ""
	}
	bestPrefix := -1
	bestSubnet := ""
	for _, named := range localNets {
		if !named.Net.Contains(ip) {
			continue
		}
		prefix, _ := named.Net.Mask.Size()
		if prefix > bestPrefix {
			bestPrefix = prefix
			bestSubnet = named.Net.String()
		}
	}
	if bestSubnet != "" {
		return bestSubnet
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return "private"
	}
	return ""
}

func sendSnapshot(cfg CompiledConfig, snapshot Snapshot) error {
	if cfg.MetricsURL == "" {
		return errors.New("metrics_url is required for sending")
	}
	return pushPrometheusMetrics(cfg, snapshot)
}

func pushPrometheusMetrics(cfg CompiledConfig, snapshot Snapshot) error {
	if cfg.MetricsURL == "" {
		return nil
	}
	endpoint, err := url.Parse(cfg.MetricsURL)
	if err != nil {
		return fmt.Errorf("parse metrics_url: %w", err)
	}
	query := endpoint.Query()
	query.Set("service", cfg.MetricsService)
	endpoint.RawQuery = query.Encode()

	timeout := time.Duration(cfg.RequestTimeoutSecs) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	req, err := http.NewRequest(http.MethodPost, endpoint.String(), strings.NewReader(prometheusMetrics(snapshot)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if cfg.MetricsAuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.MetricsAuthToken)
	}

	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("metrics endpoint %s returned %s: %s", safeEndpointURL(endpoint), resp.Status, httpErrorSummary(resp.Body))
	}
	return nil
}

func safeEndpointURL(endpoint *url.URL) string {
	safe := *endpoint
	safe.User = nil
	safe.RawQuery = ""
	safe.ForceQuery = false
	safe.Fragment = ""
	return safe.String()
}

func httpErrorSummary(body io.Reader) string {
	data, err := io.ReadAll(io.LimitReader(body, 8192))
	if err != nil {
		return "response body could not be read"
	}

	raw := string(data)
	if match := htmlTitleRe.FindStringSubmatch(raw); len(match) == 2 {
		if title := strings.Join(strings.Fields(html.UnescapeString(match[1])), " "); title != "" {
			return title
		}
	}

	summary := strings.Join(strings.Fields(raw), " ")
	if summary == "" {
		return "empty response body"
	}
	const maxRunes = 300
	runes := []rune(summary)
	if len(runes) > maxRunes {
		summary = string(runes[:maxRunes]) + "..."
	}
	return summary
}

func prometheusMetrics(snapshot Snapshot) string {
	var out strings.Builder
	hostID := fallback(snapshot.Host.ID, snapshot.Host.Name)
	hostName := fallback(snapshot.Host.Name, snapshot.Host.ID)
	base := map[string]string{"host": hostID, "host_name": hostName}
	listeners := deduplicateListeners(snapshot.Listeners)

	writePrometheusFamily(&out, "dnsnetscapeatlas_agent_info", "Agent identity and current network placement.", "gauge")
	info := cloneLabels(base)
	info["host_id"] = hostID
	info["zone"] = snapshot.Host.Zone
	writePrometheusSample(&out, "dnsnetscapeatlas_agent_info", info, 1)
	writePrometheusFamily(&out, "dnsnetscapeatlas_host_ip_info", "Individual IP addresses reported by each agent.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_network_interface_info", "Network interfaces, MAC addresses, MTU, and flags reported by each agent.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_network_interface_address_info", "IP address and subnet assignment for each host interface.", "gauge")
	reportedIPs := map[string]bool{}
	for _, networkInterface := range snapshot.Host.Interfaces {
		interfaceLabels := cloneLabels(base)
		interfaceLabels["interface"] = networkInterface.Name
		interfaceLabels["mac_address"] = networkInterface.MACAddress
		interfaceLabels["mtu"] = strconv.Itoa(networkInterface.MTU)
		interfaceLabels["flags"] = networkInterface.Flags
		writePrometheusSample(&out, "dnsnetscapeatlas_network_interface_info", interfaceLabels, 1)
		for _, address := range networkInterface.Addresses {
			labels := cloneLabels(base)
			labels["interface"] = networkInterface.Name
			labels["ip"] = address.IP
			labels["cidr"] = address.CIDR
			labels["subnet"] = address.Subnet
			labels["zone"] = address.Zone
			labels["company_public"] = strconv.FormatBool(address.CompanyPublic)
			writePrometheusSample(&out, "dnsnetscapeatlas_host_ip_info", labels, 1)
			writePrometheusSample(&out, "dnsnetscapeatlas_network_interface_address_info", labels, 1)
			reportedIPs[address.IP] = true
		}
	}
	for _, ip := range snapshot.Host.IPs {
		if reportedIPs[ip] {
			continue
		}
		labels := cloneLabels(base)
		labels["interface"] = "configured"
		labels["ip"] = ip
		labels["cidr"] = ip
		labels["subnet"] = ""
		labels["zone"] = classifyIP(nil, ip)
		labels["company_public"] = "false"
		writePrometheusSample(&out, "dnsnetscapeatlas_host_ip_info", labels, 1)
	}

	writePrometheusFamily(&out, "dnsnetscapeatlas_gateway_info", "Gateways discovered from the agent route table; no agent on the gateway is required.", "gauge")
	for _, gateway := range snapshot.Gateways {
		labels := map[string]string{
			"observer":           hostID,
			"observer_name":      hostName,
			"gateway_host":       fallback(gateway.Name, gateway.IP),
			"gateway_ip":         gateway.IP,
			"gateway_zone":       gateway.Zone,
			"gateway_subnet":     gateway.Subnet,
			"gateway_interface":  gateway.Interface,
			"destination_subnet": gateway.DestinationSubnet,
			"route_metric":       strconv.Itoa(gateway.RouteMetric),
		}
		writePrometheusSample(&out, "dnsnetscapeatlas_gateway_info", labels, 1)
	}

	writePrometheusFamily(&out, "dnsnetscapeatlas_host_system_info", "Operating system and kernel information reported by the agent.", "gauge")
	systemLabels := cloneLabels(base)
	systemLabels["architecture"] = snapshot.Host.System.Architecture
	systemLabels["kernel"] = snapshot.Host.System.Kernel
	systemLabels["os_name"] = snapshot.Host.System.OSName
	systemLabels["os_version"] = snapshot.Host.System.OSVersion
	writePrometheusSample(&out, "dnsnetscapeatlas_host_system_info", systemLabels, 1)
	writePrometheusFamily(&out, "dnsnetscapeatlas_host_memory_total_bytes", "Total usable memory reported by the host.", "gauge")
	writePrometheusSample(&out, "dnsnetscapeatlas_host_memory_total_bytes", base, snapshot.Host.System.MemoryTotalBytes)
	writePrometheusFamily(&out, "dnsnetscapeatlas_host_memory_available_bytes", "Memory available for starting new applications without swapping.", "gauge")
	writePrometheusSample(&out, "dnsnetscapeatlas_host_memory_available_bytes", base, snapshot.Host.System.MemoryAvailableBytes)

	writePrometheusFamily(&out, "dnsnetscapeatlas_host_hardware_info", "CPU model and detected virtualization or container placement.", "gauge")
	hardwareLabels := cloneLabels(base)
	hardwareLabels["container"] = snapshot.Host.Extended.ContainerHint
	hardwareLabels["cpu_model"] = snapshot.Host.Extended.CPUModel
	hardwareLabels["virtualization"] = snapshot.Host.Extended.VirtualizationHint
	writePrometheusSample(&out, "dnsnetscapeatlas_host_hardware_info", hardwareLabels, 1)
	writePrometheusFamily(&out, "dnsnetscapeatlas_host_logical_cpus", "Logical processors visible to the agent.", "gauge")
	writePrometheusSample(&out, "dnsnetscapeatlas_host_logical_cpus", base, int64(snapshot.Host.Extended.LogicalCPUs))
	writePrometheusFamily(&out, "dnsnetscapeatlas_host_uptime_seconds", "Host uptime reported by the operating system.", "gauge")
	writePrometheusFloatSample(&out, "dnsnetscapeatlas_host_uptime_seconds", base, snapshot.Host.Extended.UptimeSeconds)
	writePrometheusFamily(&out, "dnsnetscapeatlas_host_load_1", "One-minute host load average when supported.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_host_load_5", "Five-minute host load average when supported.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_host_load_15", "Fifteen-minute host load average when supported.", "gauge")
	if snapshot.Host.Extended.Load1 != nil {
		writePrometheusFloatSample(&out, "dnsnetscapeatlas_host_load_1", base, *snapshot.Host.Extended.Load1)
	}
	if snapshot.Host.Extended.Load5 != nil {
		writePrometheusFloatSample(&out, "dnsnetscapeatlas_host_load_5", base, *snapshot.Host.Extended.Load5)
	}
	if snapshot.Host.Extended.Load15 != nil {
		writePrometheusFloatSample(&out, "dnsnetscapeatlas_host_load_15", base, *snapshot.Host.Extended.Load15)
	}
	writePrometheusFamily(&out, "dnsnetscapeatlas_network_interface_link_info", "Operating-system link state for a host interface.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_network_interface_speed_bits_per_second", "Negotiated interface link speed when exposed by the operating system.", "gauge")
	for _, link := range snapshot.Host.Extended.Interfaces {
		labels := cloneLabels(base)
		labels["interface"] = link.Interface
		labels["link_state"] = link.LinkState
		writePrometheusSample(&out, "dnsnetscapeatlas_network_interface_link_info", labels, 1)
		writePrometheusSample(&out, "dnsnetscapeatlas_network_interface_speed_bits_per_second", labels, link.SpeedBPS)
	}

	writePrometheusFamily(&out, "dnsnetscapeatlas_host_disk_total_bytes", "Total bytes on a mounted disk volume.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_host_disk_available_bytes", "Available bytes on a mounted disk volume.", "gauge")
	for _, disk := range snapshot.Host.Disks {
		labels := cloneLabels(base)
		labels["device"] = disk.Device
		labels["filesystem"] = disk.Filesystem
		labels["mount_point"] = disk.MountPoint
		writePrometheusSample(&out, "dnsnetscapeatlas_host_disk_total_bytes", labels, disk.TotalBytes)
		writePrometheusSample(&out, "dnsnetscapeatlas_host_disk_available_bytes", labels, disk.AvailableBytes)
	}

	writePrometheusFamily(&out, "dnsnetscapeatlas_snapshot_timestamp_seconds", "Unix time of the snapshot produced by the agent.", "gauge")
	writePrometheusSample(&out, "dnsnetscapeatlas_snapshot_timestamp_seconds", base, snapshot.Observed.Unix())

	writePrometheusFamily(&out, "dnsnetscapeatlas_listeners", "Number of listening sockets in the current snapshot.", "gauge")
	writePrometheusSample(&out, "dnsnetscapeatlas_listeners", base, int64(len(listeners)))
	writePrometheusFamily(&out, "dnsnetscapeatlas_listener_info", "Listening ports and owning processes reported by the agent.", "gauge")
	for _, listener := range listeners {
		labels := cloneLabels(base)
		labels["bind_ip"] = listener.BindIP
		labels["port"] = strconv.Itoa(listener.Port)
		labels["process"] = listener.ProcessName
		labels["protocol"] = listener.Protocol
		writePrometheusSample(&out, "dnsnetscapeatlas_listener_info", labels, 1)
	}

	writePrometheusFamily(&out, "dnsnetscapeatlas_flows", "Number of unique daily flows retained by the agent.", "gauge")
	writePrometheusSample(&out, "dnsnetscapeatlas_flows", base, int64(len(snapshot.Flows)))
	writePrometheusFamily(&out, "dnsnetscapeatlas_flow_info", "Unique daily network flows with endpoint and process metadata.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_flow_active_connections", "Currently active sockets for a unique flow.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_flow_transmit_bits_per_second", "Current source-to-target traffic rate for a unique flow.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_flow_receive_bits_per_second", "Current target-to-source traffic rate for a unique flow.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_flow_peak_transmit_bits_per_second", "Peak daily source-to-target traffic rate for a unique flow.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_flow_peak_receive_bits_per_second", "Peak daily target-to-source traffic rate for a unique flow.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_flow_observations_today", "Number of observations for a unique flow during the current UTC day.", "gauge")
	for _, flow := range snapshot.Flows {
		labels := flowMetricLabels(hostID, hostName, flow)
		writePrometheusSample(&out, "dnsnetscapeatlas_flow_info", labels, 1)
		writePrometheusSample(&out, "dnsnetscapeatlas_flow_active_connections", labels, int64(flow.ActiveConnections))
		writePrometheusSample(&out, "dnsnetscapeatlas_flow_transmit_bits_per_second", labels, flow.TxBPS)
		writePrometheusSample(&out, "dnsnetscapeatlas_flow_receive_bits_per_second", labels, flow.RxBPS)
		writePrometheusSample(&out, "dnsnetscapeatlas_flow_peak_transmit_bits_per_second", labels, flow.PeakTxBPS)
		writePrometheusSample(&out, "dnsnetscapeatlas_flow_peak_receive_bits_per_second", labels, flow.PeakRxBPS)
		writePrometheusSample(&out, "dnsnetscapeatlas_flow_observations_today", labels, flow.Observations)
	}

	writePrometheusFamily(&out, "dnsnetscapeatlas_inferred_paths", "Number of bounded process-correlated multi-host paths retained by the agent.", "gauge")
	writePrometheusSample(&out, "dnsnetscapeatlas_inferred_paths", base, int64(len(snapshot.InferredPaths)))
	writePrometheusFamily(&out, "dnsnetscapeatlas_inferred_path_info", "Multi-host paths inferred from simultaneous inbound and outbound sockets owned by one process.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_inferred_path_active_connections", "Current active connection pairs for an inferred path.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_inferred_path_transmit_bits_per_second", "Current egress traffic rate for an inferred path.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_inferred_path_observations_today", "Number of observations for an inferred path during the current UTC day.", "gauge")
	writePrometheusFamily(&out, "dnsnetscapeatlas_inferred_path_last_seen_timestamp_seconds", "Unix time when an inferred path was last observed.", "gauge")
	for _, path := range snapshot.InferredPaths {
		labels := inferredPathMetricLabels(hostID, hostName, path)
		writePrometheusSample(&out, "dnsnetscapeatlas_inferred_path_info", labels, 1)
		writePrometheusSample(&out, "dnsnetscapeatlas_inferred_path_active_connections", labels, int64(path.ActiveConnections))
		writePrometheusSample(&out, "dnsnetscapeatlas_inferred_path_transmit_bits_per_second", labels, path.TxBPS)
		writePrometheusSample(&out, "dnsnetscapeatlas_inferred_path_observations_today", labels, path.Observations)
		writePrometheusSample(&out, "dnsnetscapeatlas_inferred_path_last_seen_timestamp_seconds", labels, path.LastSeen.Unix())
	}
	writeDiscoveryPrometheusMetrics(&out, snapshot, base)
	return out.String()
}

func writeDiscoveryPrometheusMetrics(out *strings.Builder, snapshot Snapshot, base map[string]string) {
	discovery := snapshot.Discovery
	discoveryBase := cloneLabels(base)
	discoveryBase["observer"] = fallback(snapshot.Host.ID, snapshot.Host.Name)
	discoveryBase["vantage"] = fallback(discovery.Vantage, "local")

	writePrometheusFamily(out, "dnsnetscapeatlas_discovery_enabled", "Whether read-only DNS, site, vhost, and TCP discovery is enabled.", "gauge")
	if discovery.Enabled {
		writePrometheusSample(out, "dnsnetscapeatlas_discovery_enabled", discoveryBase, 1)
	} else {
		writePrometheusSample(out, "dnsnetscapeatlas_discovery_enabled", discoveryBase, 0)
		return
	}
	writePrometheusFamily(out, "dnsnetscapeatlas_discovery_timestamp_seconds", "Unix time of the most recent application discovery pass.", "gauge")
	if !discovery.ObservedAt.IsZero() {
		writePrometheusSample(out, "dnsnetscapeatlas_discovery_timestamp_seconds", discoveryBase, discovery.ObservedAt.Unix())
	}

	writePrometheusFamily(out, "dnsnetscapeatlas_discovery_jobs_scheduled", "Number of bounded read-only discovery jobs scheduled in the most recent pass.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_discovery_job_limit", "Configured maximum number of discovery jobs for one pass.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_discovery_job_limit_reached", "Whether DNS, site, or TCP discovery candidates were truncated by the configured job limit.", "gauge")
	for _, job := range discovery.Jobs {
		if job.Kind != "dns" && job.Kind != "site" && job.Kind != "tcp" {
			continue
		}
		labels := cloneLabels(discoveryBase)
		delete(labels, "host_name")
		labels["kind"] = job.Kind
		writePrometheusSample(out, "dnsnetscapeatlas_discovery_jobs_scheduled", labels, int64(job.Scheduled))
		writePrometheusSample(out, "dnsnetscapeatlas_discovery_job_limit", labels, int64(job.Limit))
		writePrometheusSample(out, "dnsnetscapeatlas_discovery_job_limit_reached", labels, boolMetricValue(job.LimitReached))
	}

	catalogIdentityLabels := cloneLabels(discoveryBase)
	delete(catalogIdentityLabels, "host_name")
	catalogInfoLabels := cloneLabels(catalogIdentityLabels)
	catalogInfoLabels["host_name"] = discoveryBase["host_name"]
	catalogInfoLabels["error_class"] = discoveryMetricErrorClass(discovery.TargetCatalog.Error)
	writePrometheusFamily(out, "dnsnetscapeatlas_target_catalog_info", "Read-only Prometheus target-catalog status with a bounded error class.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_target_catalog_enabled", "Whether automatic target-catalog collection is enabled for this vantage.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_target_catalog_up", "Whether the most recent target-catalog request returned a valid Prometheus vector.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_target_catalog_targets", "Number of deduplicated targets accepted from the most recent target-catalog response.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_target_catalog_limit_reached", "Whether the configured target-catalog target limit truncated the most recent response.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_target_catalog_timestamp_seconds", "Unix time of the most recent target-catalog attempt.", "gauge")
	writePrometheusSample(out, "dnsnetscapeatlas_target_catalog_info", catalogInfoLabels, 1)
	writePrometheusSample(out, "dnsnetscapeatlas_target_catalog_enabled", catalogIdentityLabels, boolMetricValue(discovery.TargetCatalog.Enabled))
	writePrometheusSample(out, "dnsnetscapeatlas_target_catalog_up", catalogIdentityLabels, boolMetricValue(discovery.TargetCatalog.Up))
	writePrometheusSample(out, "dnsnetscapeatlas_target_catalog_targets", catalogIdentityLabels, int64(discovery.TargetCatalog.Targets))
	writePrometheusSample(out, "dnsnetscapeatlas_target_catalog_limit_reached", catalogIdentityLabels, boolMetricValue(discovery.TargetCatalog.LimitReached))
	if !discovery.TargetCatalog.ObservedAt.IsZero() {
		writePrometheusSample(out, "dnsnetscapeatlas_target_catalog_timestamp_seconds", catalogIdentityLabels, discovery.TargetCatalog.ObservedAt.Unix())
	}

	writePrometheusFamily(out, "dnsnetscapeatlas_dns_answer_info", "Resolver-specific A, AAAA, and CNAME answers observed without consulting the local hosts file.", "gauge")
	for _, observation := range discovery.DNS {
		labels := cloneLabels(discoveryBase)
		labels["domain"] = observation.Name
		labels["resolver"] = observation.Resolver
		labels["resolver_address"] = observation.ResolverAddress
		labels["error_class"] = discoveryMetricErrorClass(observation.Error)
		wroteAnswer := false
		for _, ip := range observation.A {
			answerLabels := cloneLabels(labels)
			answerLabels["answer"] = ip
			answerLabels["cname"] = observation.CNAME
			answerLabels["record_type"] = "A"
			answerLabels["resolved_ip"] = ip
			writePrometheusSample(out, "dnsnetscapeatlas_dns_answer_info", answerLabels, 1)
			wroteAnswer = true
		}
		for _, ip := range observation.AAAA {
			answerLabels := cloneLabels(labels)
			answerLabels["answer"] = ip
			answerLabels["cname"] = observation.CNAME
			answerLabels["record_type"] = "AAAA"
			answerLabels["resolved_ip"] = ip
			writePrometheusSample(out, "dnsnetscapeatlas_dns_answer_info", answerLabels, 1)
			wroteAnswer = true
		}
		if observation.CNAME != "" {
			answerLabels := cloneLabels(labels)
			answerLabels["answer"] = observation.CNAME
			answerLabels["cname"] = observation.CNAME
			answerLabels["record_type"] = "CNAME"
			answerLabels["resolved_ip"] = ""
			writePrometheusSample(out, "dnsnetscapeatlas_dns_answer_info", answerLabels, 1)
			wroteAnswer = true
		}
		if !wroteAnswer {
			labels["answer"] = ""
			labels["cname"] = observation.CNAME
			labels["record_type"] = ""
			labels["resolved_ip"] = ""
			writePrometheusSample(out, "dnsnetscapeatlas_dns_answer_info", labels, 0)
		}
	}

	writePrometheusFamily(out, "dnsnetscapeatlas_site_probe_info", "Read-only site probe metadata for a specific DNS answer and vantage point.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_site_probe_reachable", "Whether the configured site endpoint returned an HTTP response, including a response whose redirect was blocked by policy.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_site_probe_success", "Whether the configured site probe completed without a transport, body-read, or redirect-policy error.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_site_http_status_code", "HTTP status returned by a configured site endpoint.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_site_duration_milliseconds", "End-to-end duration of a configured site probe.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_site_body_bytes", "Number of response body bytes retained by the bounded site probe.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_site_body_truncated", "Whether the response body exceeded the configured byte limit.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_site_content_changed", "Whether the retained response body changed since the previous observation of the same endpoint.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_site_content_changes_total", "Number of retained response body changes observed for the same endpoint while it remains in agent state.", "counter")
	writePrometheusFamily(out, "dnsnetscapeatlas_site_content_changed_timestamp_seconds", "Unix time of the most recent retained response body change.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_site_tls_valid", "Whether the observed TLS certificate verified for the requested SNI name.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_site_tls_not_after_timestamp_seconds", "Unix expiration time of the observed leaf TLS certificate.", "gauge")
	for _, site := range discovery.Sites {
		identityLabels := discoverySiteIdentityMetricLabels(discoveryBase, site)
		infoLabels := discoverySiteMetricLabels(discoveryBase, site)
		writePrometheusSample(out, "dnsnetscapeatlas_site_probe_info", infoLabels, 1)
		if site.Reachable {
			writePrometheusSample(out, "dnsnetscapeatlas_site_probe_reachable", identityLabels, 1)
		} else {
			writePrometheusSample(out, "dnsnetscapeatlas_site_probe_reachable", identityLabels, 0)
		}
		if site.Reachable && strings.TrimSpace(site.Error) == "" {
			writePrometheusSample(out, "dnsnetscapeatlas_site_probe_success", identityLabels, 1)
		} else {
			writePrometheusSample(out, "dnsnetscapeatlas_site_probe_success", identityLabels, 0)
		}
		writePrometheusSample(out, "dnsnetscapeatlas_site_http_status_code", identityLabels, int64(site.StatusCode))
		writePrometheusSample(out, "dnsnetscapeatlas_site_duration_milliseconds", identityLabels, site.LatencyMillis)
		writePrometheusSample(out, "dnsnetscapeatlas_site_body_bytes", identityLabels, int64(site.BodyBytes))
		if site.BodyTruncated {
			writePrometheusSample(out, "dnsnetscapeatlas_site_body_truncated", identityLabels, 1)
		} else {
			writePrometheusSample(out, "dnsnetscapeatlas_site_body_truncated", identityLabels, 0)
		}
		if site.ContentChanged {
			writePrometheusSample(out, "dnsnetscapeatlas_site_content_changed", identityLabels, 1)
		} else {
			writePrometheusSample(out, "dnsnetscapeatlas_site_content_changed", identityLabels, 0)
		}
		writePrometheusSample(out, "dnsnetscapeatlas_site_content_changes_total", identityLabels, int64(site.ContentChanges))
		if !site.ContentChangedAt.IsZero() {
			writePrometheusSample(out, "dnsnetscapeatlas_site_content_changed_timestamp_seconds", identityLabels, site.ContentChangedAt.Unix())
		}
		if site.TLS != nil {
			if site.TLS.Verified {
				writePrometheusSample(out, "dnsnetscapeatlas_site_tls_valid", identityLabels, 1)
			} else {
				writePrometheusSample(out, "dnsnetscapeatlas_site_tls_valid", identityLabels, 0)
			}
			if !site.TLS.NotAfter.IsZero() {
				writePrometheusSample(out, "dnsnetscapeatlas_site_tls_not_after_timestamp_seconds", identityLabels, site.TLS.NotAfter.Unix())
			}
		}
	}

	writePrometheusFamily(out, "dnsnetscapeatlas_vhost_info", "Local Apache or Nginx virtual-host bindings and their backends.", "gauge")
	for _, vhost := range discovery.VHosts {
		names := append([]string(nil), vhost.Names...)
		if len(names) == 0 {
			names = []string{""}
		}
		backends := append([]string(nil), vhost.Upstreams...)
		if len(backends) == 0 {
			backends = []string{""}
		}
		listens := append([]string(nil), vhost.Listen...)
		if len(listens) == 0 {
			listens = []string{""}
		}
		for _, domain := range names {
			for _, backend := range backends {
				for _, listen := range listens {
					labels := cloneLabels(discoveryBase)
					labels["backend"] = backend
					labels["document_root"] = vhost.DocumentRoot
					labels["domain"] = domain
					labels["listen"] = listen
					labels["server"] = vhost.Server
					labels["source"] = vhost.ConfigPath
					labels["tls"] = strconv.FormatBool(discoveryVHostPortTLS(vhost, discoveryListenPort(listen)))
					writePrometheusSample(out, "dnsnetscapeatlas_vhost_info", labels, 1)
				}
			}
		}
	}

	writePrometheusFamily(out, "dnsnetscapeatlas_tcp_probe_success", "Reachability of an explicitly configured TCP endpoint from one vantage point.", "gauge")
	writePrometheusFamily(out, "dnsnetscapeatlas_tcp_probe_duration_milliseconds", "Connection duration for an explicitly configured TCP endpoint.", "gauge")
	for _, probe := range discovery.TCPProbes {
		labels := cloneLabels(discoveryBase)
		labels["domain"] = probe.Host
		labels["error_class"] = discoveryMetricErrorClass(probe.Error)
		labels["resolver"] = probe.Resolver
		labels["resolver_address"] = probe.ResolverAddress
		labels["target_address"] = probe.ResolvedIP
		labels["target_name"] = probe.Target
		labels["target_port"] = strconv.Itoa(probe.Port)
		if probe.Reachable {
			writePrometheusSample(out, "dnsnetscapeatlas_tcp_probe_success", labels, 1)
		} else {
			writePrometheusSample(out, "dnsnetscapeatlas_tcp_probe_success", labels, 0)
		}
		writePrometheusSample(out, "dnsnetscapeatlas_tcp_probe_duration_milliseconds", labels, probe.LatencyMillis)
	}

	writePrometheusFamily(out, "dnsnetscapeatlas_application_service_info", "Non-system application listeners correlated with local vhosts and service units.", "gauge")
	for _, application := range discovery.Applications {
		vhosts := append([]string(nil), application.VHosts...)
		if len(vhosts) == 0 {
			vhosts = []string{""}
		}
		for _, vhost := range vhosts {
			labels := cloneLabels(discoveryBase)
			serviceName := application.SystemdUnit
			if serviceName == "" {
				serviceName = application.ProcessName
			}
			if serviceName == "" {
				serviceName = fmt.Sprintf("%s:%d", application.Protocol, application.Port)
			}
			labels["address"] = application.BindIP
			labels["bind_ip"] = application.BindIP
			labels["name"] = serviceName
			labels["port"] = strconv.Itoa(application.Port)
			labels["process"] = application.ProcessName
			labels["protocol"] = application.Protocol
			labels["service"] = serviceName
			labels["service_name"] = serviceName
			labels["source"] = "local_listener"
			labels["technology"] = application.ProcessName
			labels["unit"] = application.SystemdUnit
			labels["vhost"] = vhost
			writePrometheusSample(out, "dnsnetscapeatlas_application_service_info", labels, 1)
		}
	}
}

func discoverySiteMetricLabels(base map[string]string, site SiteObservation) map[string]string {
	labels := discoverySiteIdentityMetricLabels(base, site)
	labels["host_name"] = base["host_name"]
	labels["content_type"] = site.Headers["Content-Type"]
	labels["error_class"] = discoveryMetricErrorClass(site.Error)
	labels["server"] = site.Headers["Server"]
	labels["target_source"] = site.TargetSource
	labels["technologies"] = strings.Join(site.Technologies, ",")
	if site.TLS != nil {
		labels["tls_issuer"] = site.TLS.Issuer
		labels["tls_subject"] = site.TLS.Subject
		labels["tls_version"] = site.TLS.Version
	} else {
		labels["tls_issuer"] = ""
		labels["tls_subject"] = ""
		labels["tls_version"] = ""
	}
	return labels
}

func discoverySiteIdentityMetricLabels(base map[string]string, site SiteObservation) map[string]string {
	labels := cloneLabels(base)
	delete(labels, "host_name")
	parsed, _ := url.Parse(site.URL)
	scheme := ""
	portText := ""
	pathText := ""
	if parsed != nil {
		scheme = strings.ToLower(parsed.Scheme)
		portText = parsed.Port()
		pathText = parsed.EscapedPath()
	}
	if portText == "" {
		switch scheme {
		case "http":
			portText = "80"
		case "https":
			portText = "443"
		}
	}
	labels["domain"] = site.Host
	labels["path"] = pathText
	labels["port"] = portText
	labels["resolved_ip"] = site.ResolvedIP
	labels["resolver"] = site.Resolver
	labels["resolver_address"] = site.ResolverAddress
	labels["scheme"] = scheme
	labels["site"] = site.Target
	labels["url"] = site.URL
	return labels
}

func discoveryMetricErrorClass(message string) string {
	message = strings.ToLower(strings.TrimSpace(message))
	switch {
	case message == "":
		return ""
	case strings.Contains(message, "redirect"):
		return "redirect_blocked"
	case strings.Contains(message, "limit reached"), strings.Contains(message, "safety limit"):
		return "limit_reached"
	case strings.Contains(message, "http 401"), strings.Contains(message, "http 403"),
		strings.Contains(message, "unauthorized"), strings.Contains(message, "forbidden"),
		strings.Contains(message, "authentication"):
		return "authentication"
	case strings.Contains(message, "timeout"), strings.Contains(message, "deadline exceeded"):
		return "timeout"
	case strings.Contains(message, "connection refused"):
		return "connection_refused"
	case strings.Contains(message, "no such host"), strings.Contains(message, "nxdomain"),
		strings.Contains(message, "name error"), strings.Contains(message, "dns response code 3"):
		return "dns_not_found"
	case strings.Contains(message, "certificate"), strings.Contains(message, "x509"), strings.Contains(message, "tls"):
		return "tls_error"
	case strings.Contains(message, "blocked"), strings.Contains(message, "unconfigured"):
		return "policy_blocked"
	case strings.Contains(message, "invalid"), strings.Contains(message, "empty"):
		return "invalid_target"
	case strings.Contains(message, "network is unreachable"), strings.Contains(message, "no route"):
		return "unreachable"
	default:
		return "other"
	}
}

func boolMetricValue(value bool) int64 {
	if value {
		return 1
	}
	return 0
}

func flowMetricLabels(observerID, observerName string, flow FlowRecord) map[string]string {
	return map[string]string{
		"observer":              observerID,
		"observer_name":         observerName,
		"protocol":              flow.Protocol,
		"source_id":             flow.SourceID,
		"source_host":           fallback(flow.SourceName, flow.SourceID),
		"source_ip":             flow.SourceIP,
		"source_company_public": strconv.FormatBool(flow.SourceCompanyPublic),
		"source_local":          strconv.FormatBool(flow.SourceLocal),
		"source_process":        flow.SourceProcess,
		"source_subnet":         flow.SourceSubnet,
		"source_zone":           flow.SourceZone,
		"target_id":             flow.TargetID,
		"target_host":           fallback(flow.TargetName, flow.TargetID),
		"target_ip":             flow.TargetIP,
		"target_company_public": strconv.FormatBool(flow.TargetCompanyPublic),
		"target_local":          strconv.FormatBool(flow.TargetLocal),
		"target_port":           strconv.Itoa(flow.TargetPort),
		"target_process":        flow.TargetProcess,
		"target_subnet":         flow.TargetSubnet,
		"target_zone":           flow.TargetZone,
		"gateway_host":          flow.GatewayName,
		"gateway_ip":            flow.GatewayIP,
		"gateway_zone":          flow.GatewayZone,
		"gateway_subnet":        flow.GatewaySubnet,
		"gateway_interface":     flow.GatewayInterface,
	}
}

func inferredPathMetricLabels(observerID, observerName string, path InferredPathRecord) map[string]string {
	return map[string]string{
		"confidence":       path.MatchConfidence,
		"egress_port":      strconv.Itoa(path.EgressPort),
		"egress_protocol":  path.EgressProtocol,
		"ingress_port":     strconv.Itoa(path.IngressPort),
		"ingress_protocol": path.IngressProtocol,
		"observer":         observerID,
		"observer_name":    observerName,
		"path_id":          path.PathID,
		"process":          path.ProcessName,
		"source_id":        path.SourceID,
		"source_host":      fallback(path.SourceName, path.SourceID),
		"source_ip":        path.SourceIP,
		"source_subnet":    path.SourceSubnet,
		"source_zone":      path.SourceZone,
		"target_id":        path.TargetID,
		"target_host":      fallback(path.TargetName, path.TargetID),
		"target_ip":        path.TargetIP,
		"target_subnet":    path.TargetSubnet,
		"target_zone":      path.TargetZone,
		"via_id":           path.ViaID,
		"via_egress_ip":    path.ViaEgressIP,
		"via_host":         fallback(path.ViaName, path.ViaID),
		"via_ingress_ip":   path.ViaIngressIP,
		"via_subnet":       path.ViaSubnet,
		"via_zone":         path.ViaZone,
	}
}

func writePrometheusFamily(out *strings.Builder, name, help, metricType string) {
	fmt.Fprintf(out, "# HELP %s %s\n", name, help)
	fmt.Fprintf(out, "# TYPE %s %s\n", name, metricType)
}

func writePrometheusSample(out *strings.Builder, name string, labels map[string]string, value int64) {
	writePrometheusValue(out, name, labels, strconv.FormatInt(value, 10))
}

func writePrometheusFloatSample(out *strings.Builder, name string, labels map[string]string, value float64) {
	writePrometheusValue(out, name, labels, strconv.FormatFloat(value, 'f', -1, 64))
}

func writePrometheusValue(out *strings.Builder, name string, labels map[string]string, value string) {
	keys := make([]string, 0, len(labels))
	for key := range labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out.WriteString(name)
	if len(keys) > 0 {
		out.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			fmt.Fprintf(out, `%s="%s"`, key, escapePrometheusLabel(labels[key]))
		}
		out.WriteByte('}')
	}
	fmt.Fprintf(out, " %s\n", value)
}

func escapePrometheusLabel(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return strings.ReplaceAll(value, `"`, `\"`)
}

func cloneLabels(source map[string]string) map[string]string {
	cloned := make(map[string]string, len(source))
	for key, value := range source {
		cloned[key] = value
	}
	return cloned
}

func writeJSON(w io.Writer, value any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func atomicWriteJSON(path string, value any) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil && directory != "." {
		return err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tempFile, err := os.CreateTemp(directory, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tempPath := tempFile.Name()
	defer os.Remove(tempPath)
	if err := tempFile.Chmod(0o600); err != nil {
		_ = tempFile.Close()
		return err
	}
	if _, err := tempFile.Write(data); err != nil {
		_ = tempFile.Close()
		return err
	}
	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return err
	}
	if err := tempFile.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func stringSlicesEqual(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func fallbackZone(values ...string) string {
	for _, value := range values {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "internal", "external", "mixed":
			return strings.ToLower(strings.TrimSpace(value))
		}
	}
	return "internal"
}

func fallback(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return "unknown"
}
