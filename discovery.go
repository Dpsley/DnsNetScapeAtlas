package main

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DiscoveryConfig controls the opt-in, read-only application discovery pass.
// No target is contacted unless it is explicitly configured or is derived from
// an allowlisted local Apache/Nginx virtual-host file.
type DiscoveryConfig struct {
	Enabled                    bool                   `json:"enabled"`
	IntervalSeconds            int                    `json:"interval_seconds"`
	Vantage                    string                 `json:"vantage"`
	DNSResolvers               []DNSResolverConfig    `json:"dns_resolvers"`
	DNSNames                   []string               `json:"dns_names"`
	TargetCatalog              TargetCatalogConfig    `json:"target_catalog"`
	SiteTargets                []SiteTargetConfig     `json:"site_targets"`
	TCPTargets                 []TCPProbeTargetConfig `json:"tcp_targets"`
	AutoVHostDiscovery         bool                   `json:"auto_vhost_discovery"`
	Paths                      []string               `json:"paths"`
	VHostConfigGlobs           []string               `json:"vhost_config_globs"`
	ProcRoot                   string                 `json:"proc_root,omitempty"`
	DNSTimeoutMilliseconds     int                    `json:"dns_timeout_milliseconds"`
	HTTPTimeoutMilliseconds    int                    `json:"http_timeout_milliseconds"`
	TCPTimeoutMilliseconds     int                    `json:"tcp_timeout_milliseconds"`
	MaxConcurrency             int                    `json:"max_concurrency"`
	MaxBodyBytes               int64                  `json:"max_body_bytes"`
	MaxDNSNames                int                    `json:"max_dns_names"`
	MaxAddressesPerName        int                    `json:"max_addresses_per_name"`
	MaxDNSJobs                 int                    `json:"max_dns_jobs"`
	MaxSiteProbeJobs           int                    `json:"max_site_probe_jobs"`
	MaxTCPProbeJobs            int                    `json:"max_tcp_probe_jobs"`
	MaxRedirects               int                    `json:"max_redirects"`
	MaxVHostFiles              int                    `json:"max_vhost_files"`
	MaxVHostConfigBytesPerFile int64                  `json:"max_vhost_config_bytes_per_file"`
	maxRedirectsConfigured     bool
}

func (cfg *DiscoveryConfig) UnmarshalJSON(data []byte) error {
	type discoveryConfigAlias DiscoveryConfig
	var decoded discoveryConfigAlias
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*cfg = DiscoveryConfig(decoded)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	_, cfg.maxRedirectsConfigured = fields["max_redirects"]
	return nil
}

type DNSResolverConfig struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Network string `json:"network,omitempty"`
}

type TargetCatalogConfig struct {
	Enabled                bool     `json:"enabled"`
	PrometheusURL          string   `json:"prometheus_url"`
	Address                string   `json:"address"`
	AllowedDomains         []string `json:"allowed_domains"`
	Resolvers              []string `json:"resolvers,omitempty"`
	AllowCIDRs             []string `json:"allow_cidrs,omitempty"`
	DenyCIDRs              []string `json:"deny_cidrs,omitempty"`
	AllowSpecialAddresses  bool     `json:"allow_special_addresses,omitempty"`
	TimeoutMilliseconds    int      `json:"timeout_milliseconds"`
	FreshnessSeconds       int      `json:"freshness_seconds"`
	MaxTargets             int      `json:"max_targets"`
	BearerTokenEnvironment string   `json:"bearer_token_environment"`
}

type SiteTargetConfig struct {
	Name                  string   `json:"name"`
	Source                string   `json:"source,omitempty"`
	URL                   string   `json:"url"`
	Host                  string   `json:"host,omitempty"`
	Resolvers             []string `json:"resolvers,omitempty"`
	Addresses             []string `json:"addresses,omitempty"`
	Paths                 []string `json:"paths,omitempty"`
	AllowCIDRs            []string `json:"allow_cidrs,omitempty"`
	DenyCIDRs             []string `json:"deny_cidrs,omitempty"`
	AllowSpecialAddresses bool     `json:"allow_special_addresses,omitempty"`
}

type TCPProbeTargetConfig struct {
	Name                  string   `json:"name"`
	Host                  string   `json:"host"`
	Port                  int      `json:"port"`
	Resolvers             []string `json:"resolvers,omitempty"`
	Addresses             []string `json:"addresses,omitempty"`
	AllowCIDRs            []string `json:"allow_cidrs,omitempty"`
	DenyCIDRs             []string `json:"deny_cidrs,omitempty"`
	AllowSpecialAddresses bool     `json:"allow_special_addresses,omitempty"`
}

type VHostObservation struct {
	Server       string   `json:"server"`
	ConfigPath   string   `json:"config_path"`
	Names        []string `json:"names"`
	Listen       []string `json:"listen"`
	DocumentRoot string   `json:"document_root,omitempty"`
	Upstreams    []string `json:"upstreams,omitempty"`
	TLS          bool     `json:"tls"`
}

type DNSObservation struct {
	Name            string    `json:"name"`
	Resolver        string    `json:"resolver"`
	ResolverAddress string    `json:"resolver_address"`
	CNAME           string    `json:"cname,omitempty"`
	A               []string  `json:"a,omitempty"`
	AAAA            []string  `json:"aaaa,omitempty"`
	Error           string    `json:"error,omitempty"`
	ObservedAt      time.Time `json:"observed_at"`
}

type TLSObservation struct {
	Version            string    `json:"version,omitempty"`
	CipherSuite        string    `json:"cipher_suite,omitempty"`
	NegotiatedProtocol string    `json:"negotiated_protocol,omitempty"`
	ServerName         string    `json:"server_name,omitempty"`
	Subject            string    `json:"subject,omitempty"`
	Issuer             string    `json:"issuer,omitempty"`
	SerialNumber       string    `json:"serial_number,omitempty"`
	NotBefore          time.Time `json:"not_before,omitempty"`
	NotAfter           time.Time `json:"not_after,omitempty"`
	DNSNames           []string  `json:"dns_names,omitempty"`
	Verified           bool      `json:"verified"`
	VerificationError  string    `json:"verification_error,omitempty"`
}

type SiteObservation struct {
	Target           string            `json:"target"`
	TargetSource     string            `json:"target_source,omitempty"`
	Vantage          string            `json:"vantage"`
	Resolver         string            `json:"resolver,omitempty"`
	ResolverAddress  string            `json:"resolver_address,omitempty"`
	URL              string            `json:"url"`
	Host             string            `json:"host"`
	ResolvedIP       string            `json:"resolved_ip,omitempty"`
	StatusCode       int               `json:"status_code,omitempty"`
	Reachable        bool              `json:"reachable"`
	LatencyMillis    int64             `json:"latency_milliseconds"`
	Redirects        []string          `json:"redirects,omitempty"`
	Title            string            `json:"title,omitempty"`
	BodySHA256       string            `json:"body_sha256,omitempty"`
	BodyBytes        int               `json:"body_bytes,omitempty"`
	BodyTruncated    bool              `json:"body_truncated"`
	ContentChanged   bool              `json:"content_changed"`
	ContentChanges   uint64            `json:"content_changes"`
	ContentChangedAt time.Time         `json:"content_changed_at,omitempty"`
	Headers          map[string]string `json:"headers,omitempty"`
	Technologies     []string          `json:"technologies,omitempty"`
	TLS              *TLSObservation   `json:"tls,omitempty"`
	Error            string            `json:"error,omitempty"`
	ObservedAt       time.Time         `json:"observed_at"`
}

type TCPProbeObservation struct {
	Target          string    `json:"target"`
	Vantage         string    `json:"vantage"`
	Host            string    `json:"host"`
	Port            int       `json:"port"`
	ResolvedIP      string    `json:"resolved_ip,omitempty"`
	Resolver        string    `json:"resolver,omitempty"`
	ResolverAddress string    `json:"resolver_address,omitempty"`
	Reachable       bool      `json:"reachable"`
	LatencyMillis   int64     `json:"latency_milliseconds"`
	Error           string    `json:"error,omitempty"`
	ObservedAt      time.Time `json:"observed_at"`
}

type ApplicationObservation struct {
	ProcessName string   `json:"process_name,omitempty"`
	PID         int      `json:"pid,omitempty"`
	SystemdUnit string   `json:"systemd_unit,omitempty"`
	Protocol    string   `json:"protocol"`
	BindIP      string   `json:"bind_ip"`
	Port        int      `json:"port"`
	VHosts      []string `json:"vhosts,omitempty"`
}

type TargetCatalogObservation struct {
	Enabled      bool      `json:"enabled"`
	Up           bool      `json:"up"`
	Targets      int       `json:"targets"`
	LimitReached bool      `json:"limit_reached"`
	Error        string    `json:"error,omitempty"`
	ObservedAt   time.Time `json:"observed_at,omitempty"`
}

type DiscoverySiteContentState struct {
	BodySHA256       string    `json:"body_sha256"`
	Fingerprint      string    `json:"fingerprint"`
	ContentChanges   uint64    `json:"content_changes"`
	ContentChangedAt time.Time `json:"content_changed_at,omitempty"`
	LastSuccessfulAt time.Time `json:"last_successful_at"`
}

type DiscoveryJobObservation struct {
	Kind         string `json:"kind"`
	Scheduled    int    `json:"scheduled"`
	Limit        int    `json:"limit"`
	LimitReached bool   `json:"limit_reached"`
}

type DiscoverySnapshot struct {
	Enabled            bool                      `json:"enabled"`
	Vantage            string                    `json:"vantage"`
	ObservedAt         time.Time                 `json:"observed_at"`
	ContentFingerprint string                    `json:"content_fingerprint,omitempty"`
	TargetCatalog      TargetCatalogObservation  `json:"target_catalog"`
	Jobs               []DiscoveryJobObservation `json:"jobs,omitempty"`
	VHosts             []VHostObservation        `json:"vhosts,omitempty"`
	DNS                []DNSObservation          `json:"dns,omitempty"`
	Sites              []SiteObservation         `json:"sites,omitempty"`
	TCPProbes          []TCPProbeObservation     `json:"tcp_probes,omitempty"`
	Applications       []ApplicationObservation  `json:"applications,omitempty"`
	Errors             []string                  `json:"errors,omitempty"`
}

const (
	defaultDiscoveryIntervalSeconds                  = 300
	defaultDiscoveryDNSTimeoutMilliseconds           = 1500
	defaultDiscoveryHTTPTimeoutMilliseconds          = 5000
	defaultDiscoveryTCPTimeoutMilliseconds           = 1500
	defaultDiscoveryMaxConcurrency                   = 8
	defaultDiscoveryMaxBodyBytes               int64 = 256 * 1024
	defaultDiscoveryMaxDNSNames                      = 1024
	defaultDiscoveryMaxAddressesPerName              = 8
	defaultDiscoveryMaxDNSJobs                       = 512
	defaultDiscoveryMaxSiteProbeJobs                 = 512
	defaultDiscoveryMaxTCPProbeJobs                  = 1024
	defaultDiscoveryMaxRedirects                     = 3
	defaultDiscoveryMaxVHostFiles                    = 128
	defaultDiscoveryMaxVHostConfigBytes        int64 = 2 * 1024 * 1024
	defaultDiscoveryCatalogTimeoutMilliseconds       = 3000
	defaultDiscoveryCatalogFreshnessSeconds          = 900
	defaultDiscoveryCatalogMaxTargets                = 1024
	defaultDiscoverySiteContentStateTTL              = 30 * 24 * time.Hour
	defaultDiscoverySiteContentStateMaxEntries       = 10000
	defaultDiscoveryMaxResolvers                     = 64
)

var (
	discoveryTitleRE  = regexp.MustCompile(`(?is)<title[^>]*>\s*(.*?)\s*</title>`)
	discoveryURLRE    = regexp.MustCompile(`https?://[^\s"'<>]+`)
	discoverySecretRE = regexp.MustCompile(`(?i)\b(authorization|api[_-]?key|token|password|passwd|secret)\s*[:=]\s*[^\s&,;]+`)
	discoverySpaceRE  = regexp.MustCompile(`\s+`)
)

func DefaultDiscoveryConfig() DiscoveryConfig {
	return DiscoveryConfig{
		Enabled:         false,
		IntervalSeconds: defaultDiscoveryIntervalSeconds,
		Vantage:         "local",
		DNSResolvers:    []DNSResolverConfig{},
		DNSNames:        []string{},
		TargetCatalog: TargetCatalogConfig{
			Enabled:                false,
			AllowedDomains:         []string{},
			Resolvers:              []string{},
			AllowCIDRs:             []string{},
			DenyCIDRs:              []string{},
			TimeoutMilliseconds:    defaultDiscoveryCatalogTimeoutMilliseconds,
			FreshnessSeconds:       defaultDiscoveryCatalogFreshnessSeconds,
			MaxTargets:             defaultDiscoveryCatalogMaxTargets,
			BearerTokenEnvironment: "ATLAS_CATALOG_TOKEN",
		},
		SiteTargets:                []SiteTargetConfig{},
		TCPTargets:                 []TCPProbeTargetConfig{},
		Paths:                      []string{"/"},
		VHostConfigGlobs:           []string{},
		ProcRoot:                   "/proc",
		DNSTimeoutMilliseconds:     defaultDiscoveryDNSTimeoutMilliseconds,
		HTTPTimeoutMilliseconds:    defaultDiscoveryHTTPTimeoutMilliseconds,
		TCPTimeoutMilliseconds:     defaultDiscoveryTCPTimeoutMilliseconds,
		MaxConcurrency:             defaultDiscoveryMaxConcurrency,
		MaxBodyBytes:               defaultDiscoveryMaxBodyBytes,
		MaxDNSNames:                defaultDiscoveryMaxDNSNames,
		MaxAddressesPerName:        defaultDiscoveryMaxAddressesPerName,
		MaxDNSJobs:                 defaultDiscoveryMaxDNSJobs,
		MaxSiteProbeJobs:           defaultDiscoveryMaxSiteProbeJobs,
		MaxTCPProbeJobs:            defaultDiscoveryMaxTCPProbeJobs,
		MaxRedirects:               defaultDiscoveryMaxRedirects,
		MaxVHostFiles:              defaultDiscoveryMaxVHostFiles,
		MaxVHostConfigBytesPerFile: defaultDiscoveryMaxVHostConfigBytes,
	}
}

func defaultDiscoveryConfig() DiscoveryConfig {
	return DefaultDiscoveryConfig()
}

func normalizeDiscoveryConfig(cfg DiscoveryConfig) DiscoveryConfig {
	defaults := DefaultDiscoveryConfig()
	if cfg.IntervalSeconds <= 0 {
		cfg.IntervalSeconds = defaults.IntervalSeconds
	}
	cfg.IntervalSeconds = discoveryClamp(cfg.IntervalSeconds, 10, 86400)
	if strings.TrimSpace(cfg.Vantage) == "" {
		cfg.Vantage = defaults.Vantage
	} else {
		cfg.Vantage = discoveryCleanLabel(cfg.Vantage, 96)
	}
	if cfg.DNSTimeoutMilliseconds <= 0 {
		cfg.DNSTimeoutMilliseconds = defaults.DNSTimeoutMilliseconds
	}
	cfg.DNSTimeoutMilliseconds = discoveryClamp(cfg.DNSTimeoutMilliseconds, 100, 60000)
	if cfg.HTTPTimeoutMilliseconds <= 0 {
		cfg.HTTPTimeoutMilliseconds = defaults.HTTPTimeoutMilliseconds
	}
	cfg.HTTPTimeoutMilliseconds = discoveryClamp(cfg.HTTPTimeoutMilliseconds, 100, 120000)
	if cfg.TCPTimeoutMilliseconds <= 0 {
		cfg.TCPTimeoutMilliseconds = defaults.TCPTimeoutMilliseconds
	}
	cfg.TCPTimeoutMilliseconds = discoveryClamp(cfg.TCPTimeoutMilliseconds, 100, 60000)
	if cfg.MaxConcurrency <= 0 {
		cfg.MaxConcurrency = defaults.MaxConcurrency
	}
	cfg.MaxConcurrency = discoveryClamp(cfg.MaxConcurrency, 1, 64)
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaults.MaxBodyBytes
	}
	if cfg.MaxBodyBytes > 4*1024*1024 {
		cfg.MaxBodyBytes = 4 * 1024 * 1024
	}
	if cfg.MaxDNSNames <= 0 {
		cfg.MaxDNSNames = defaults.MaxDNSNames
	}
	cfg.MaxDNSNames = discoveryClamp(cfg.MaxDNSNames, 1, 10000)
	if cfg.MaxAddressesPerName <= 0 {
		cfg.MaxAddressesPerName = defaults.MaxAddressesPerName
	}
	cfg.MaxAddressesPerName = discoveryClamp(cfg.MaxAddressesPerName, 1, 64)
	if cfg.MaxDNSJobs <= 0 {
		cfg.MaxDNSJobs = defaults.MaxDNSJobs
	}
	cfg.MaxDNSJobs = discoveryClamp(cfg.MaxDNSJobs, 1, 100000)
	if cfg.MaxSiteProbeJobs <= 0 {
		cfg.MaxSiteProbeJobs = defaults.MaxSiteProbeJobs
	}
	cfg.MaxSiteProbeJobs = discoveryClamp(cfg.MaxSiteProbeJobs, 1, 100000)
	if cfg.MaxTCPProbeJobs <= 0 {
		cfg.MaxTCPProbeJobs = defaults.MaxTCPProbeJobs
	}
	cfg.MaxTCPProbeJobs = discoveryClamp(cfg.MaxTCPProbeJobs, 1, 100000)
	if cfg.MaxRedirects < 0 {
		cfg.MaxRedirects = 0
	}
	if cfg.MaxRedirects == 0 && !cfg.maxRedirectsConfigured {
		cfg.MaxRedirects = defaults.MaxRedirects
	}
	cfg.MaxRedirects = discoveryClamp(cfg.MaxRedirects, 0, 10)
	if cfg.MaxVHostFiles <= 0 {
		cfg.MaxVHostFiles = defaults.MaxVHostFiles
	}
	cfg.MaxVHostFiles = discoveryClamp(cfg.MaxVHostFiles, 1, 1024)
	if cfg.MaxVHostConfigBytesPerFile <= 0 {
		cfg.MaxVHostConfigBytesPerFile = defaults.MaxVHostConfigBytesPerFile
	}
	if cfg.MaxVHostConfigBytesPerFile > 16*1024*1024 {
		cfg.MaxVHostConfigBytesPerFile = 16 * 1024 * 1024
	}
	if strings.TrimSpace(cfg.ProcRoot) == "" {
		cfg.ProcRoot = defaults.ProcRoot
	}
	cfg.ProcRoot = filepath.Clean(cfg.ProcRoot)
	cfg.Paths = normalizeDiscoveryPaths(cfg.Paths)
	if len(cfg.Paths) == 0 {
		cfg.Paths = append([]string(nil), defaults.Paths...)
	}
	if cfg.AutoVHostDiscovery && len(cfg.VHostConfigGlobs) == 0 {
		cfg.VHostConfigGlobs = []string{
			"/etc/nginx/sites-enabled/*",
			"/etc/nginx/conf.d/*.conf",
			"/etc/apache2/sites-enabled/*",
			"/etc/httpd/conf.d/*.conf",
		}
	}
	cfg.VHostConfigGlobs = discoveryUniqueTrimmed(cfg.VHostConfigGlobs)
	for i := range cfg.DNSResolvers {
		cfg.DNSResolvers[i].Name = discoveryCleanLabel(cfg.DNSResolvers[i].Name, 96)
		cfg.DNSResolvers[i].Address = strings.TrimSpace(cfg.DNSResolvers[i].Address)
		cfg.DNSResolvers[i].Network = strings.ToLower(strings.TrimSpace(cfg.DNSResolvers[i].Network))
		if cfg.DNSResolvers[i].Network != "tcp" {
			cfg.DNSResolvers[i].Network = "udp"
		}
		if cfg.DNSResolvers[i].Name == "" {
			cfg.DNSResolvers[i].Name = cfg.DNSResolvers[i].Address
		}
	}
	cfg.DNSResolvers = normalizeDiscoveryResolvers(cfg.DNSResolvers, defaultDiscoveryMaxResolvers)
	cfg.DNSNames = normalizeDiscoveryDNSNames(cfg.DNSNames, cfg.MaxDNSNames)
	cfg.TargetCatalog = normalizeDiscoveryTargetCatalog(cfg.TargetCatalog)
	for i := range cfg.SiteTargets {
		cfg.SiteTargets[i] = normalizeDiscoverySiteTarget(cfg.SiteTargets[i], cfg.Paths)
	}
	for i := range cfg.TCPTargets {
		cfg.TCPTargets[i].Name = discoveryCleanLabel(cfg.TCPTargets[i].Name, 128)
		cfg.TCPTargets[i].Host = discoveryHostname(cfg.TCPTargets[i].Host)
		cfg.TCPTargets[i].Resolvers = discoveryLimitStrings(
			discoveryUniqueTrimmed(cfg.TCPTargets[i].Resolvers),
			defaultDiscoveryMaxResolvers,
		)
		cfg.TCPTargets[i].Addresses = normalizeDiscoveryAddresses(cfg.TCPTargets[i].Addresses, cfg.MaxAddressesPerName)
		cfg.TCPTargets[i].AllowCIDRs = normalizeDiscoveryCIDRs(cfg.TCPTargets[i].AllowCIDRs, 64)
		cfg.TCPTargets[i].DenyCIDRs = normalizeDiscoveryCIDRs(cfg.TCPTargets[i].DenyCIDRs, 64)
	}
	return cfg
}

func normalizeDiscoverySiteTarget(target SiteTargetConfig, fallbackPaths []string) SiteTargetConfig {
	target.Name = discoveryCleanLabel(target.Name, 128)
	target.Source = discoveryCleanLabel(target.Source, 96)
	if target.Source == "" {
		target.Source = "configured"
	}
	target.Host = discoveryHostname(target.Host)
	target.Resolvers = discoveryLimitStrings(
		discoveryUniqueTrimmed(target.Resolvers),
		defaultDiscoveryMaxResolvers,
	)
	target.Addresses = normalizeDiscoveryAddresses(target.Addresses, 64)
	target.AllowCIDRs = normalizeDiscoveryCIDRs(target.AllowCIDRs, 64)
	target.DenyCIDRs = normalizeDiscoveryCIDRs(target.DenyCIDRs, 64)
	target.URL = sanitizeDiscoveryURL(target.URL)
	target.Paths = normalizeDiscoveryPaths(target.Paths)
	if len(target.Paths) == 0 {
		if parsed, err := url.Parse(target.URL); err == nil && parsed.EscapedPath() != "" && parsed.EscapedPath() != "/" {
			target.Paths = []string{normalizeDiscoveryPath(parsed.EscapedPath())}
		} else {
			target.Paths = append([]string(nil), fallbackPaths...)
		}
	}
	if target.Name == "" {
		target.Name = target.Host
		if target.Name == "" {
			if parsed, err := url.Parse(target.URL); err == nil {
				target.Name = discoveryHostname(parsed.Hostname())
			}
		}
	}
	return target
}

func normalizeDiscoveryTargetCatalog(cfg TargetCatalogConfig) TargetCatalogConfig {
	cfg.PrometheusURL = strings.TrimSpace(cfg.PrometheusURL)
	cfg.Address = normalizeDiscoveryCatalogAddress(cfg.Address)
	cfg.AllowedDomains = normalizeDiscoveryCatalogDomains(cfg.AllowedDomains, 256)
	cfg.Resolvers = discoveryLimitStrings(
		discoveryUniqueTrimmed(cfg.Resolvers),
		defaultDiscoveryMaxResolvers,
	)
	cfg.AllowCIDRs = normalizeDiscoveryCIDRs(cfg.AllowCIDRs, 64)
	cfg.DenyCIDRs = normalizeDiscoveryCIDRs(cfg.DenyCIDRs, 64)
	if cfg.TimeoutMilliseconds <= 0 {
		cfg.TimeoutMilliseconds = defaultDiscoveryCatalogTimeoutMilliseconds
	}
	cfg.TimeoutMilliseconds = discoveryClamp(cfg.TimeoutMilliseconds, 100, 30000)
	if cfg.FreshnessSeconds <= 0 {
		cfg.FreshnessSeconds = defaultDiscoveryCatalogFreshnessSeconds
	}
	cfg.FreshnessSeconds = discoveryClamp(cfg.FreshnessSeconds, 60, 86400)
	if cfg.MaxTargets <= 0 {
		cfg.MaxTargets = defaultDiscoveryCatalogMaxTargets
	}
	cfg.MaxTargets = discoveryClamp(cfg.MaxTargets, 1, 10000)
	cfg.BearerTokenEnvironment = discoveryCleanEnvironmentName(cfg.BearerTokenEnvironment)
	if cfg.BearerTokenEnvironment == "" {
		cfg.BearerTokenEnvironment = "ATLAS_CATALOG_TOKEN"
	}
	return cfg
}

func discoverySiteContentFingerprint(cfg DiscoveryConfig) string {
	return strings.Join([]string{
		"sha256-retained-prefix-v1",
		"max_body_bytes=" + strconv.FormatInt(cfg.MaxBodyBytes, 10),
		"max_redirects=" + strconv.Itoa(cfg.MaxRedirects),
	}, "\x00")
}

type discoveryDNSJob struct {
	host     string
	resolver DNSResolverConfig
	priority int
}

type discoveryDNSRequest struct {
	host      string
	resolvers []string
	priority  int
}

func collectDiscoverySnapshot(cfg DiscoveryConfig, listeners []Listener, now time.Time) DiscoverySnapshot {
	cfg = normalizeDiscoveryConfig(cfg)
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	snapshot := DiscoverySnapshot{
		Enabled:            cfg.Enabled,
		Vantage:            cfg.Vantage,
		ObservedAt:         now,
		ContentFingerprint: discoverySiteContentFingerprint(cfg),
	}
	if !cfg.Enabled {
		return snapshot
	}

	if cfg.AutoVHostDiscovery {
		snapshot.VHosts, snapshot.Errors = collectDiscoveryVHosts(cfg)
	}
	snapshot.Applications = collectDiscoveryApplications(listeners, snapshot.VHosts, cfg.ProcRoot)
	siteTargets := mergeDiscoverySiteTargets(cfg.SiteTargets, autoDiscoverySiteTargets(snapshot.VHosts, listeners, cfg.Paths))
	catalogTargets, catalogObservation := collectDiscoveryCatalogTargets(cfg.TargetCatalog, cfg.Paths, now)
	snapshot.TargetCatalog = catalogObservation
	if catalogObservation.Error != "" {
		snapshot.Errors = append(snapshot.Errors, catalogObservation.Error)
	}
	siteTargets = mergeDiscoverySiteTargets(siteTargets, catalogTargets)

	dnsJobs, dnsErrors, dnsJobLimitReached := buildDiscoveryDNSJobs(cfg, siteTargets)
	snapshot.Errors = append(snapshot.Errors, dnsErrors...)
	snapshot.Jobs = append(snapshot.Jobs, DiscoveryJobObservation{
		Kind:         "dns",
		Scheduled:    len(dnsJobs),
		Limit:        cfg.MaxDNSJobs,
		LimitReached: dnsJobLimitReached,
	})
	if dnsJobLimitReached {
		snapshot.Errors = append(snapshot.Errors, "DNS job limit reached")
	}
	snapshot.DNS = runDiscoveryJobs(dnsJobs, cfg.MaxConcurrency, func(job discoveryDNSJob) DNSObservation {
		return lookupDiscoveryDNS(job.host, job.resolver, time.Duration(cfg.DNSTimeoutMilliseconds)*time.Millisecond, cfg.MaxAddressesPerName, now)
	})
	sortDiscoveryDNS(snapshot.DNS)

	dnsIndex := make(map[string]DNSObservation, len(snapshot.DNS))
	for _, observation := range snapshot.DNS {
		dnsIndex[discoveryDNSIndexKey(observation.Name, observation.Resolver, observation.ResolverAddress)] = observation
	}

	siteJobs, siteJobLimitReached := buildDiscoverySiteJobsCapped(
		siteTargets,
		cfg,
		dnsIndex,
		now,
		cfg.MaxSiteProbeJobs,
	)
	sortDiscoverySiteJobs(siteJobs)
	snapshot.Jobs = append(snapshot.Jobs, DiscoveryJobObservation{
		Kind:         "site",
		Scheduled:    len(siteJobs),
		Limit:        cfg.MaxSiteProbeJobs,
		LimitReached: siteJobLimitReached,
	})
	if siteJobLimitReached {
		snapshot.Errors = append(snapshot.Errors, "site probe job limit reached")
	}
	snapshot.Sites = runDiscoveryJobs(siteJobs, cfg.MaxConcurrency, func(job discoverySiteJob) SiteObservation {
		return probeDiscoverySite(job, cfg)
	})
	sortDiscoverySites(snapshot.Sites)

	tcpJobs, tcpJobLimitReached := buildDiscoveryTCPJobsCapped(
		cfg.TCPTargets,
		cfg,
		dnsIndex,
		now,
		cfg.MaxTCPProbeJobs,
	)
	sortDiscoveryTCPJobs(tcpJobs)
	snapshot.Jobs = append(snapshot.Jobs, DiscoveryJobObservation{
		Kind:         "tcp",
		Scheduled:    len(tcpJobs),
		Limit:        cfg.MaxTCPProbeJobs,
		LimitReached: tcpJobLimitReached,
	})
	if tcpJobLimitReached {
		snapshot.Errors = append(snapshot.Errors, "TCP probe job limit reached")
	}
	snapshot.TCPProbes = runDiscoveryJobs(tcpJobs, cfg.MaxConcurrency, func(job discoveryTCPJob) TCPProbeObservation {
		return probeDiscoveryTCP(job, cfg)
	})
	sortDiscoveryTCP(snapshot.TCPProbes)
	snapshot.Errors = discoveryUniqueTrimmed(snapshot.Errors)
	return snapshot
}

func markDiscoverySiteContentChanges(
	current *DiscoverySnapshot,
	contentState map[string]DiscoverySiteContentState,
	previous DiscoverySnapshot,
	now time.Time,
) map[string]DiscoverySiteContentState {
	if current == nil {
		return contentState
	}
	if now.IsZero() {
		now = current.ObservedAt
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if contentState == nil {
		contentState = make(map[string]DiscoverySiteContentState)
	}
	if len(contentState) == 0 {
		for _, site := range previous.Sites {
			if site.BodySHA256 == "" || strings.TrimSpace(site.Error) != "" {
				continue
			}
			successfulAt := site.ObservedAt
			if successfulAt.IsZero() {
				successfulAt = previous.ObservedAt
			}
			contentState[discoverySiteObservationKey(site)] = DiscoverySiteContentState{
				BodySHA256:       site.BodySHA256,
				Fingerprint:      previous.ContentFingerprint,
				ContentChanges:   site.ContentChanges,
				ContentChangedAt: site.ContentChangedAt,
				LastSuccessfulAt: successfulAt,
			}
		}
	}
	for index := range current.Sites {
		site := &current.Sites[index]
		key := discoverySiteObservationKey(*site)
		previousState, ok := contentState[key]
		if ok {
			site.ContentChanges = previousState.ContentChanges
			site.ContentChangedAt = previousState.ContentChangedAt
		}
		if site.BodySHA256 == "" || strings.TrimSpace(site.Error) != "" {
			continue
		}
		if ok &&
			previousState.Fingerprint == current.ContentFingerprint &&
			previousState.BodySHA256 != "" &&
			site.BodySHA256 != previousState.BodySHA256 {
			site.ContentChanged = true
			site.ContentChanges++
			site.ContentChangedAt = site.ObservedAt
		}
		successfulAt := site.ObservedAt
		if successfulAt.IsZero() {
			successfulAt = now
		}
		contentState[key] = DiscoverySiteContentState{
			BodySHA256:       site.BodySHA256,
			Fingerprint:      current.ContentFingerprint,
			ContentChanges:   site.ContentChanges,
			ContentChangedAt: site.ContentChangedAt,
			LastSuccessfulAt: successfulAt,
		}
	}
	pruneDiscoverySiteContentState(
		contentState,
		now,
		defaultDiscoverySiteContentStateTTL,
		defaultDiscoverySiteContentStateMaxEntries,
	)
	return contentState
}

func discoverySiteObservationKey(site SiteObservation) string {
	return strings.Join([]string{
		strings.ToLower(strings.TrimSpace(site.Target)),
		strings.ToLower(strings.TrimSpace(site.Vantage)),
		strings.ToLower(strings.TrimSpace(site.URL)),
		strings.ToLower(strings.TrimSpace(site.Host)),
		strings.TrimSpace(site.ResolvedIP),
		strings.ToLower(strings.TrimSpace(site.Resolver)),
		strings.ToLower(strings.TrimSpace(site.ResolverAddress)),
	}, "\x00")
}

func pruneDiscoverySiteContentState(
	contentState map[string]DiscoverySiteContentState,
	now time.Time,
	ttl time.Duration,
	limit int,
) {
	if contentState == nil {
		return
	}
	if ttl > 0 {
		cutoff := now.Add(-ttl)
		for key, state := range contentState {
			if state.LastSuccessfulAt.IsZero() || state.LastSuccessfulAt.Before(cutoff) {
				delete(contentState, key)
			}
		}
	}
	if limit <= 0 || len(contentState) <= limit {
		return
	}
	type entry struct {
		key  string
		when time.Time
	}
	entries := make([]entry, 0, len(contentState))
	for key, state := range contentState {
		entries = append(entries, entry{key: key, when: state.LastSuccessfulAt})
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].when.Equal(entries[j].when) {
			return entries[i].when.After(entries[j].when)
		}
		return entries[i].key < entries[j].key
	})
	for _, candidate := range entries[limit:] {
		delete(contentState, candidate.key)
	}
}

func discoveryLimitJobs[T any](jobs []T, limit int) ([]T, bool) {
	if limit > 0 && len(jobs) > limit {
		return jobs[:limit], true
	}
	return jobs, false
}

func sortDiscoveryDNSJobs(jobs []discoveryDNSJob) {
	sort.Slice(jobs, func(i, j int) bool {
		if jobs[i].priority != jobs[j].priority {
			return jobs[i].priority < jobs[j].priority
		}
		if jobs[i].host != jobs[j].host {
			return jobs[i].host < jobs[j].host
		}
		return discoveryResolverKey(jobs[i].resolver) < discoveryResolverKey(jobs[j].resolver)
	})
}

func buildDiscoveryDNSJobs(cfg DiscoveryConfig, siteTargets []SiteTargetConfig) ([]discoveryDNSJob, []string, bool) {
	requests := make([]discoveryDNSRequest, 0, len(siteTargets)+len(cfg.TCPTargets)+len(cfg.DNSNames))
	addRequest := func(host string, resolvers []string, priority int) {
		host = discoveryHostname(host)
		if host == "" || net.ParseIP(host) != nil {
			return
		}
		requests = append(requests, discoveryDNSRequest{
			host:      host,
			resolvers: append([]string(nil), resolvers...),
			priority:  priority,
		})
	}
	for _, target := range siteTargets {
		addRequest(discoverySiteHost(target), target.Resolvers, discoverySiteTargetPriority(target))
	}
	for _, target := range cfg.TCPTargets {
		addRequest(target.Host, target.Resolvers, 0)
	}
	for _, host := range cfg.DNSNames {
		addRequest(host, nil, 0)
	}
	sort.Slice(requests, func(i, j int) bool {
		if requests[i].priority != requests[j].priority {
			return requests[i].priority < requests[j].priority
		}
		if requests[i].host != requests[j].host {
			return requests[i].host < requests[j].host
		}
		return strings.Join(requests[i].resolvers, "\x01") < strings.Join(requests[j].resolvers, "\x01")
	})

	jobs := make([]discoveryDNSJob, 0, min(cfg.MaxDNSJobs, len(requests)))
	seen := map[string]bool{}
	var errorsFound []string
	for _, request := range requests {
		resolvers, resolverErrors := selectDiscoveryResolvers(cfg.DNSResolvers, request.resolvers)
		errorsFound = append(errorsFound, resolverErrors...)
		for _, resolver := range resolvers {
			key := strings.ToLower(request.host) + "\x00" + discoveryResolverKey(resolver)
			if seen[key] {
				continue
			}
			if cfg.MaxDNSJobs > 0 && len(jobs) >= cfg.MaxDNSJobs {
				sortDiscoveryDNSJobs(jobs)
				return jobs, errorsFound, true
			}
			seen[key] = true
			jobs = append(jobs, discoveryDNSJob{
				host:     request.host,
				resolver: resolver,
				priority: request.priority,
			})
		}
	}
	sortDiscoveryDNSJobs(jobs)
	return jobs, errorsFound, false
}

func runDiscoveryJobs[T any, R any](jobs []T, concurrency int, fn func(T) R) []R {
	if len(jobs) == 0 {
		return nil
	}
	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > len(jobs) {
		concurrency = len(jobs)
	}
	results := make([]R, len(jobs))
	indexes := make(chan int)
	var workers sync.WaitGroup
	workers.Add(concurrency)
	for worker := 0; worker < concurrency; worker++ {
		go func() {
			defer workers.Done()
			for index := range indexes {
				results[index] = fn(jobs[index])
			}
		}()
	}
	for index := range jobs {
		indexes <- index
	}
	close(indexes)
	workers.Wait()
	return results
}

func lookupDiscoveryDNS(host string, resolverConfig DNSResolverConfig, timeout time.Duration, maxAddresses int, now time.Time) DNSObservation {
	observation := DNSObservation{
		Name:            discoveryHostname(host),
		Resolver:        resolverConfig.Name,
		ResolverAddress: discoveryResolverAddress(resolverConfig.Address),
		ObservedAt:      now,
	}
	if observation.Resolver == "" {
		observation.Resolver = observation.ResolverAddress
	}
	if observation.Name == "" {
		observation.Error = "invalid DNS name"
		return observation
	}
	if observation.ResolverAddress == "" {
		observation.Error = "DNS resolver address is empty"
		return observation
	}
	var errorsFound []string
	for _, queryType := range []uint16{discoveryDNSRecordCNAME, discoveryDNSRecordA, discoveryDNSRecordAAAA} {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		records, err := queryDiscoveryDNSWire(ctx, resolverConfig, observation.Name, queryType)
		cancel()
		if err != nil {
			errorsFound = append(errorsFound, err.Error())
			continue
		}
		observation.A = append(observation.A, records.a...)
		observation.AAAA = append(observation.AAAA, records.aaaa...)
		for _, cname := range records.cnames {
			cname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cname)), ".")
			if cname != "" && cname != strings.TrimSuffix(strings.ToLower(observation.Name), ".") {
				observation.CNAME = cname
				break
			}
		}
	}
	observation.A = discoveryLimitStrings(discoveryUniqueTrimmed(observation.A), maxAddresses)
	observation.AAAA = discoveryLimitStrings(discoveryUniqueTrimmed(observation.AAAA), maxAddresses)
	if len(observation.A) == 0 && len(observation.AAAA) == 0 {
		observation.Error = sanitizeDiscoveryError(strings.Join(discoveryUniqueTrimmed(errorsFound), "; "))
		if observation.Error == "" {
			observation.Error = "DNS returned no A or AAAA addresses"
		}
	}
	return observation
}

const (
	discoveryDNSRecordA     uint16 = 1
	discoveryDNSRecordCNAME uint16 = 5
	discoveryDNSRecordAAAA  uint16 = 28
)

type discoveryDNSRecords struct {
	a      []string
	aaaa   []string
	cnames []string
}

func queryDiscoveryDNSWire(ctx context.Context, config DNSResolverConfig, name string, queryType uint16) (discoveryDNSRecords, error) {
	message, transactionID, err := buildDiscoveryDNSQuery(name, queryType)
	if err != nil {
		return discoveryDNSRecords{}, err
	}
	address := discoveryResolverAddress(config.Address)
	if address == "" {
		return discoveryDNSRecords{}, fmt.Errorf("DNS resolver address is empty")
	}
	network := strings.ToLower(strings.TrimSpace(config.Network))
	if network == "tcp" {
		response, err := exchangeDiscoveryDNSTCP(ctx, address, message)
		if err != nil {
			return discoveryDNSRecords{}, err
		}
		return parseDiscoveryDNSResponse(response, transactionID, name)
	}
	response, truncated, err := exchangeDiscoveryDNSUDP(ctx, address, message)
	if err != nil {
		return discoveryDNSRecords{}, err
	}
	if truncated {
		response, err = exchangeDiscoveryDNSTCP(ctx, address, message)
		if err != nil {
			return discoveryDNSRecords{}, err
		}
	}
	return parseDiscoveryDNSResponse(response, transactionID, name)
}

func buildDiscoveryDNSQuery(name string, queryType uint16) ([]byte, uint16, error) {
	name = strings.TrimSuffix(discoveryHostname(name), ".")
	if name == "" || len(name) > 253 {
		return nil, 0, fmt.Errorf("invalid DNS name")
	}
	var randomID [2]byte
	if _, err := cryptorand.Read(randomID[:]); err != nil {
		return nil, 0, fmt.Errorf("create DNS transaction ID: %w", err)
	}
	transactionID := binary.BigEndian.Uint16(randomID[:])
	message := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(message[0:2], transactionID)
	binary.BigEndian.PutUint16(message[2:4], 0x0100)
	binary.BigEndian.PutUint16(message[4:6], 1)
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, 0, fmt.Errorf("invalid DNS label")
		}
		message = append(message, byte(len(label)))
		message = append(message, label...)
	}
	message = append(message, 0, 0, 0, 0, 1)
	binary.BigEndian.PutUint16(message[len(message)-4:len(message)-2], queryType)
	return message, transactionID, nil
}

func exchangeDiscoveryDNSUDP(ctx context.Context, address string, message []byte) ([]byte, bool, error) {
	dialer := net.Dialer{}
	connection, err := dialer.DialContext(ctx, "udp", address)
	if err != nil {
		return nil, false, sanitizeDiscoveryDNSError("DNS UDP dial", err)
	}
	defer connection.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	if _, err := connection.Write(message); err != nil {
		return nil, false, sanitizeDiscoveryDNSError("DNS UDP write", err)
	}
	response := make([]byte, 65535)
	size, err := connection.Read(response)
	if err != nil {
		return nil, false, sanitizeDiscoveryDNSError("DNS UDP read", err)
	}
	response = response[:size]
	if len(response) < 12 {
		return nil, false, fmt.Errorf("short DNS UDP response")
	}
	truncated := binary.BigEndian.Uint16(response[2:4])&0x0200 != 0
	return response, truncated, nil
}

func exchangeDiscoveryDNSTCP(ctx context.Context, address string, message []byte) ([]byte, error) {
	dialer := net.Dialer{}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, sanitizeDiscoveryDNSError("DNS TCP dial", err)
	}
	defer connection.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	if len(message) > 65535 {
		return nil, fmt.Errorf("DNS query too large")
	}
	framed := make([]byte, len(message)+2)
	binary.BigEndian.PutUint16(framed[:2], uint16(len(message)))
	copy(framed[2:], message)
	if _, err := connection.Write(framed); err != nil {
		return nil, sanitizeDiscoveryDNSError("DNS TCP write", err)
	}
	lengthBytes := make([]byte, 2)
	if _, err := io.ReadFull(connection, lengthBytes); err != nil {
		return nil, sanitizeDiscoveryDNSError("DNS TCP length read", err)
	}
	responseLength := int(binary.BigEndian.Uint16(lengthBytes))
	if responseLength < 12 {
		return nil, fmt.Errorf("short DNS TCP response")
	}
	response := make([]byte, responseLength)
	if _, err := io.ReadFull(connection, response); err != nil {
		return nil, sanitizeDiscoveryDNSError("DNS TCP response read", err)
	}
	return response, nil
}

func sanitizeDiscoveryDNSError(operation string, err error) error {
	return fmt.Errorf("%s: %s", operation, sanitizeDiscoveryError(err.Error()))
}

func parseDiscoveryDNSResponse(message []byte, transactionID uint16, queryName string) (discoveryDNSRecords, error) {
	if len(message) < 12 {
		return discoveryDNSRecords{}, fmt.Errorf("short DNS response")
	}
	if binary.BigEndian.Uint16(message[:2]) != transactionID {
		return discoveryDNSRecords{}, fmt.Errorf("DNS transaction ID mismatch")
	}
	flags := binary.BigEndian.Uint16(message[2:4])
	if flags&0x8000 == 0 {
		return discoveryDNSRecords{}, fmt.Errorf("invalid DNS response flags")
	}
	if responseCode := flags & 0x000f; responseCode != 0 {
		return discoveryDNSRecords{}, fmt.Errorf("DNS response code %d", responseCode)
	}
	questionCount := int(binary.BigEndian.Uint16(message[4:6]))
	answerCount := int(binary.BigEndian.Uint16(message[6:8]))
	if questionCount != 1 {
		return discoveryDNSRecords{}, fmt.Errorf("unexpected DNS question count %d", questionCount)
	}
	queryName = normalizeDiscoveryDNSOwner(queryName)
	if queryName == "" {
		return discoveryDNSRecords{}, fmt.Errorf("invalid DNS query name")
	}
	offset := 12
	for question := 0; question < questionCount; question++ {
		name, next, err := readDiscoveryDNSName(message, offset, 0)
		if err != nil {
			return discoveryDNSRecords{}, err
		}
		if normalizeDiscoveryDNSOwner(name) != queryName {
			return discoveryDNSRecords{}, fmt.Errorf("DNS question name mismatch")
		}
		offset = next
		if offset+4 > len(message) {
			return discoveryDNSRecords{}, fmt.Errorf("truncated DNS question")
		}
		offset += 4
	}
	type answerRecord struct {
		owner      string
		recordType uint16
		address    string
		target     string
	}
	answerRecords := make([]answerRecord, 0, answerCount)
	for record := 0; record < answerCount; record++ {
		owner, next, err := readDiscoveryDNSName(message, offset, 0)
		if err != nil {
			return discoveryDNSRecords{}, err
		}
		owner = normalizeDiscoveryDNSOwner(owner)
		offset = next
		if offset+10 > len(message) {
			return discoveryDNSRecords{}, fmt.Errorf("truncated DNS record")
		}
		recordType := binary.BigEndian.Uint16(message[offset : offset+2])
		recordClass := binary.BigEndian.Uint16(message[offset+2 : offset+4])
		dataLength := int(binary.BigEndian.Uint16(message[offset+8 : offset+10]))
		dataOffset := offset + 10
		dataEnd := dataOffset + dataLength
		if dataEnd > len(message) {
			return discoveryDNSRecords{}, fmt.Errorf("truncated DNS record data")
		}
		if recordClass == 1 {
			switch recordType {
			case discoveryDNSRecordA:
				if dataLength == net.IPv4len {
					answerRecords = append(answerRecords, answerRecord{
						owner: owner, recordType: recordType,
						address: net.IP(message[dataOffset:dataEnd]).String(),
					})
				}
			case discoveryDNSRecordAAAA:
				if dataLength == net.IPv6len {
					answerRecords = append(answerRecords, answerRecord{
						owner: owner, recordType: recordType,
						address: net.IP(message[dataOffset:dataEnd]).String(),
					})
				}
			case discoveryDNSRecordCNAME:
				cname, _, nameErr := readDiscoveryDNSName(message, dataOffset, 0)
				if nameErr == nil && cname != "" {
					answerRecords = append(answerRecords, answerRecord{
						owner: owner, recordType: recordType,
						target: normalizeDiscoveryDNSOwner(cname),
					})
				}
			}
		}
		offset = dataEnd
	}

	// Only accept addresses owned by the original question or by a CNAME target
	// reachable from it. Authority/additional glue is deliberately ignored.
	allowedOwners := map[string]bool{queryName: true}
	queue := []string{queryName}
	var records discoveryDNSRecords
	for len(queue) > 0 && len(allowedOwners) <= 64 {
		owner := queue[0]
		queue = queue[1:]
		for _, record := range answerRecords {
			if record.recordType != discoveryDNSRecordCNAME || record.owner != owner || record.target == "" {
				continue
			}
			records.cnames = append(records.cnames, record.target)
			if !allowedOwners[record.target] {
				allowedOwners[record.target] = true
				queue = append(queue, record.target)
			}
		}
	}
	for _, record := range answerRecords {
		if !allowedOwners[record.owner] {
			continue
		}
		switch record.recordType {
		case discoveryDNSRecordA:
			records.a = append(records.a, record.address)
		case discoveryDNSRecordAAAA:
			records.aaaa = append(records.aaaa, record.address)
		}
	}
	records.a = discoveryUniqueTrimmed(records.a)
	records.aaaa = discoveryUniqueTrimmed(records.aaaa)
	records.cnames = discoveryUniqueTrimmed(records.cnames)
	return records, nil
}

func normalizeDiscoveryDNSOwner(value string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
}

func readDiscoveryDNSName(message []byte, offset, depth int) (string, int, error) {
	if depth > 20 || offset < 0 || offset >= len(message) {
		return "", offset, fmt.Errorf("invalid compressed DNS name")
	}
	var labels []string
	nextOffset := offset
	jumped := false
	for {
		if offset >= len(message) {
			return "", nextOffset, fmt.Errorf("truncated DNS name")
		}
		length := int(message[offset])
		if length&0xc0 == 0xc0 {
			if offset+1 >= len(message) {
				return "", nextOffset, fmt.Errorf("truncated DNS name pointer")
			}
			pointer := ((length & 0x3f) << 8) | int(message[offset+1])
			suffix, _, err := readDiscoveryDNSName(message, pointer, depth+1)
			if err != nil {
				return "", nextOffset, err
			}
			if suffix != "" {
				labels = append(labels, suffix)
			}
			if !jumped {
				nextOffset = offset + 2
			}
			return strings.Join(labels, "."), nextOffset, nil
		}
		if length&0xc0 != 0 {
			return "", nextOffset, fmt.Errorf("invalid DNS label length")
		}
		offset++
		if length == 0 {
			if !jumped {
				nextOffset = offset
			}
			return strings.Join(labels, "."), nextOffset, nil
		}
		if length > 63 || offset+length > len(message) {
			return "", nextOffset, fmt.Errorf("truncated DNS label")
		}
		labels = append(labels, string(message[offset:offset+length]))
		offset += length
		if !jumped {
			nextOffset = offset
		}
	}
}

func discoveryResolverAddress(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(address); err == nil && host != "" && port != "" {
		host = strings.Trim(host, "[]")
		portNumber, portErr := strconv.Atoi(port)
		if net.ParseIP(host) == nil || portErr != nil || portNumber < 1 || portNumber > 65535 {
			return ""
		}
		return net.JoinHostPort(host, strconv.Itoa(portNumber))
	}
	host := strings.Trim(address, "[]")
	if net.ParseIP(host) == nil {
		return ""
	}
	return net.JoinHostPort(host, "53")
}

func discoveryResolverKey(resolver DNSResolverConfig) string {
	return strings.ToLower(strings.TrimSpace(resolver.Name)) + "\x00" + strings.ToLower(discoveryResolverAddress(resolver.Address))
}

func normalizeDiscoveryResolvers(resolvers []DNSResolverConfig, limit int) []DNSResolverConfig {
	result := append([]DNSResolverConfig(nil), resolvers...)
	sort.Slice(result, func(i, j int) bool {
		left := discoveryResolverKey(result[i]) + "\x00" + result[i].Network
		right := discoveryResolverKey(result[j]) + "\x00" + result[j].Network
		return left < right
	})
	seen := make(map[string]bool, len(result))
	compacted := result[:0]
	for _, resolver := range result {
		key := discoveryResolverKey(resolver)
		if seen[key] {
			continue
		}
		seen[key] = true
		compacted = append(compacted, resolver)
		if limit > 0 && len(compacted) >= limit {
			break
		}
	}
	return compacted
}

func discoveryDNSIndexKey(host, resolver, address string) string {
	return strings.ToLower(discoveryHostname(host)) + "\x00" + strings.ToLower(strings.TrimSpace(resolver)) + "\x00" + strings.ToLower(discoveryResolverAddress(address))
}

func selectDiscoveryResolvers(configured []DNSResolverConfig, selected []string) ([]DNSResolverConfig, []string) {
	if len(selected) == 0 {
		return append([]DNSResolverConfig(nil), configured...), nil
	}
	byKey := make(map[string]DNSResolverConfig, len(configured)*2)
	for _, resolver := range configured {
		if resolver.Name != "" {
			byKey[strings.ToLower(resolver.Name)] = resolver
		}
		if resolver.Address != "" {
			byKey[strings.ToLower(resolver.Address)] = resolver
			byKey[strings.ToLower(discoveryResolverAddress(resolver.Address))] = resolver
		}
	}
	var result []DNSResolverConfig
	var errorsFound []string
	seen := map[string]bool{}
	for _, key := range selected {
		resolver, ok := byKey[strings.ToLower(strings.TrimSpace(key))]
		if !ok {
			errorsFound = append(errorsFound, sanitizeDiscoveryError("unknown DNS resolver "+key))
			continue
		}
		resolverKey := discoveryResolverKey(resolver)
		if !seen[resolverKey] {
			seen[resolverKey] = true
			result = append(result, resolver)
		}
	}
	return result, errorsFound
}

type discoveryAddress struct {
	ip              string
	resolver        string
	resolverAddress string
	explicit        bool
}

type discoverySiteJob struct {
	target     SiteTargetConfig
	address    discoveryAddress
	requestURL string
	now        time.Time
	errorText  string
}

func discoverySiteTargetPriority(target SiteTargetConfig) int {
	switch strings.ToLower(strings.TrimSpace(target.Source)) {
	case "", "configured":
		return 0
	case "prometheus_vhost_catalog":
		return 2
	default:
		return 1
	}
}

func sortDiscoverySiteJobs(jobs []discoverySiteJob) {
	sort.Slice(jobs, func(i, j int) bool {
		leftPriority := discoverySiteTargetPriority(jobs[i].target)
		rightPriority := discoverySiteTargetPriority(jobs[j].target)
		if leftPriority != rightPriority {
			return leftPriority < rightPriority
		}
		return discoverySiteJobKey(jobs[i]) < discoverySiteJobKey(jobs[j])
	})
}

func discoverySiteJobKey(job discoverySiteJob) string {
	return strings.Join([]string{
		strings.ToLower(strings.TrimSpace(job.target.Name)),
		strings.ToLower(strings.TrimSpace(job.target.Source)),
		strings.ToLower(strings.TrimSpace(job.target.URL)),
		strings.ToLower(discoverySiteHost(job.target)),
		strings.ToLower(strings.TrimSpace(job.requestURL)),
		strings.TrimSpace(job.address.ip),
		strings.ToLower(strings.TrimSpace(job.address.resolver)),
		strings.ToLower(strings.TrimSpace(job.address.resolverAddress)),
		strings.ToLower(strings.TrimSpace(job.errorText)),
	}, "\x00")
}

func buildDiscoverySiteJobs(targets []SiteTargetConfig, cfg DiscoveryConfig, dnsIndex map[string]DNSObservation, now time.Time) []discoverySiteJob {
	jobs, _ := buildDiscoverySiteJobsCapped(targets, cfg, dnsIndex, now, 0)
	return jobs
}

func buildDiscoverySiteJobsCapped(
	targets []SiteTargetConfig,
	cfg DiscoveryConfig,
	dnsIndex map[string]DNSObservation,
	now time.Time,
	limit int,
) ([]discoverySiteJob, bool) {
	var jobs []discoverySiteJob
	targets = append([]SiteTargetConfig(nil), targets...)
	sort.Slice(targets, func(i, j int) bool {
		leftPriority := discoverySiteTargetPriority(targets[i])
		rightPriority := discoverySiteTargetPriority(targets[j])
		if leftPriority != rightPriority {
			return leftPriority < rightPriority
		}
		return discoverySiteTargetSortKey(targets[i]) < discoverySiteTargetSortKey(targets[j])
	})
	appendJob := func(job discoverySiteJob) bool {
		if limit > 0 && len(jobs) >= limit {
			return false
		}
		jobs = append(jobs, job)
		return true
	}
	limitReached := false
targetLoop:
	for _, target := range targets {
		host := discoverySiteHost(target)
		requestURLs := discoveryTargetURLs(target)
		addresses := configuredDiscoveryAddresses(target.Addresses)
		if net.ParseIP(host) != nil {
			addresses = append(addresses, discoveryAddress{ip: host, resolver: "literal", explicit: true})
		}
		resolvers, _ := selectDiscoveryResolvers(cfg.DNSResolvers, target.Resolvers)
		for _, resolver := range resolvers {
			observation, ok := dnsIndex[discoveryDNSIndexKey(host, resolver.Name, resolver.Address)]
			if !ok {
				continue
			}
			for _, address := range append(append([]string(nil), observation.A...), observation.AAAA...) {
				addresses = append(addresses, discoveryAddress{
					ip:              address,
					resolver:        observation.Resolver,
					resolverAddress: observation.ResolverAddress,
				})
			}
		}
		addresses = filterDiscoveryAddresses(
			addresses,
			target.AllowCIDRs,
			target.DenyCIDRs,
			target.AllowSpecialAddresses,
		)
		addresses = uniqueDiscoveryAddresses(addresses, cfg.MaxAddressesPerName)
		if len(requestURLs) == 0 {
			if !appendJob(discoverySiteJob{
				target: target,
				now:    now,
				errorText: sanitizeDiscoveryError(
					fmt.Sprintf("invalid site URL for target %s", target.Name),
				),
			}) {
				limitReached = true
				break targetLoop
			}
			continue
		}
		if len(addresses) == 0 {
			for _, requestURL := range requestURLs {
				if !appendJob(discoverySiteJob{
					target:     target,
					requestURL: requestURL,
					now:        now,
					errorText:  "no resolved or configured address",
				}) {
					limitReached = true
					break targetLoop
				}
			}
			continue
		}
		for _, requestURL := range requestURLs {
			for _, address := range addresses {
				if !appendJob(discoverySiteJob{
					target:     target,
					address:    address,
					requestURL: requestURL,
					now:        now,
				}) {
					limitReached = true
					break targetLoop
				}
			}
		}
	}
	return jobs, limitReached
}

func discoverySiteTargetSortKey(target SiteTargetConfig) string {
	return strings.Join([]string{
		strings.ToLower(strings.TrimSpace(target.Name)),
		strings.ToLower(strings.TrimSpace(target.Source)),
		strings.ToLower(strings.TrimSpace(target.URL)),
		strings.ToLower(discoverySiteHost(target)),
		strings.Join(target.Resolvers, ","),
		strings.Join(target.Addresses, ","),
		strings.Join(target.Paths, ","),
	}, "\x00")
}

func discoveryTargetURLs(target SiteTargetConfig) []string {
	parsed, err := url.Parse(target.URL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil {
		return nil
	}
	host := discoverySiteHost(target)
	if host == "" {
		return nil
	}
	portText := parsed.Port()
	parsed.Host = discoveryURLHost(host)
	if portText != "" {
		parsed.Host = net.JoinHostPort(host, portText)
	}
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	var result []string
	paths := target.Paths
	if len(paths) == 0 {
		paths = []string{parsed.EscapedPath()}
	}
	for _, targetPath := range paths {
		targetPath = normalizeDiscoveryPath(targetPath)
		if targetPath == "" {
			continue
		}
		copyURL := *parsed
		copyURL.Path = targetPath
		copyURL.RawPath = ""
		copyURL.RawQuery = ""
		copyURL.ForceQuery = false
		copyURL.Fragment = ""
		result = append(result, copyURL.String())
	}
	return discoveryUniqueTrimmed(result)
}

func probeDiscoverySite(job discoverySiteJob, cfg DiscoveryConfig) SiteObservation {
	observation := SiteObservation{
		Target:          job.target.Name,
		TargetSource:    job.target.Source,
		Vantage:         cfg.Vantage,
		Resolver:        job.address.resolver,
		ResolverAddress: job.address.resolverAddress,
		URL:             sanitizeDiscoveryURL(job.requestURL),
		Host:            discoverySiteHost(job.target),
		ResolvedIP:      job.address.ip,
		ObservedAt:      job.now,
	}
	if job.errorText != "" {
		observation.Error = sanitizeDiscoveryError(job.errorText)
		return observation
	}
	parsed, err := url.Parse(job.requestURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil {
		observation.Error = "invalid or unsafe site URL"
		return observation
	}
	if net.ParseIP(job.address.ip) == nil {
		observation.Error = "invalid resolved address"
		return observation
	}
	requestHost := discoveryHostname(parsed.Hostname())
	if requestHost == "" {
		observation.Error = "invalid HTTP host"
		return observation
	}
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	initialEndpoint := discoveryURLEndpoint(parsed)
	hostHeader := parsed.Host
	dialer := &net.Dialer{Timeout: time.Duration(cfg.TCPTimeoutMilliseconds) * time.Millisecond}
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         requestHost,
		InsecureSkipVerify: true, // Verification is performed explicitly below so invalid certificates remain observable.
	}
	transport := &http.Transport{
		Proxy:             nil,
		DialContext:       discoveryPinnedDialContext(dialer, requestHost, job.address.ip),
		TLSClientConfig:   tlsConfig,
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	redirects := make([]string, 0, cfg.MaxRedirects)
	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(cfg.HTTPTimeoutMilliseconds) * time.Millisecond,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) > cfg.MaxRedirects {
				return fmt.Errorf("redirect limit reached")
			}
			if request.URL.Scheme != "http" && request.URL.Scheme != "https" {
				return fmt.Errorf("blocked redirect scheme")
			}
			if request.URL.User != nil {
				return fmt.Errorf("blocked redirect credentials")
			}
			if !strings.EqualFold(discoveryHostname(request.URL.Hostname()), requestHost) {
				return fmt.Errorf("blocked cross-host redirect")
			}
			if !discoveryRedirectEndpointAllowed(initialEndpoint, request.URL, via) {
				return fmt.Errorf("blocked redirect port or protocol")
			}
			request.URL.RawQuery = ""
			request.URL.ForceQuery = false
			request.URL.Fragment = ""
			request.Host = discoveryHostHeader(request.URL, requestHost)
			request.Header.Del("Authorization")
			request.Header.Del("Cookie")
			redirects = append(redirects, sanitizeDiscoveryURL(request.URL.String()))
			return nil
		},
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, parsed.String(), nil)
	if err != nil {
		observation.Error = sanitizeDiscoveryError(err.Error())
		return observation
	}
	request.Host = hostHeader
	request.Close = true
	request.Header.Set("User-Agent", "DnsNetScapeAtlas/read-only-discovery")
	request.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.1")

	started := time.Now()
	response, requestErr := client.Do(request)
	observation.LatencyMillis = time.Since(started).Milliseconds()
	observation.Redirects = redirects
	if requestErr != nil && response == nil {
		observation.Error = sanitizeDiscoveryError(requestErr.Error())
		return observation
	}
	if response == nil {
		observation.Error = "HTTP request returned no response"
		return observation
	}
	defer response.Body.Close()
	observation.StatusCode = response.StatusCode
	observation.Reachable = true
	observation.Headers = discoveryAllowedHeaders(response.Header)
	if response.TLS != nil {
		observation.TLS = discoveryTLSObservation(response.TLS, requestHost)
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, cfg.MaxBodyBytes+1))
	if int64(len(body)) > cfg.MaxBodyBytes {
		body = body[:cfg.MaxBodyBytes]
		observation.BodyTruncated = true
	}
	observation.BodyBytes = len(body)
	if readErr == nil {
		sum := sha256.Sum256(body)
		observation.BodySHA256 = hex.EncodeToString(sum[:])
		if len(body) > 0 {
			observation.Title = discoveryHTMLTitle(body)
		}
	}
	observation.Technologies = discoveryTechnologyFingerprints(observation.Headers, body)
	if readErr != nil {
		observation.Error = sanitizeDiscoveryError(readErr.Error())
	}
	if requestErr != nil {
		observation.Error = sanitizeDiscoveryError(requestErr.Error())
	}
	return observation
}

func discoveryPinnedDialContext(dialer *net.Dialer, allowedHost, pinnedIP string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, portText, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid HTTP destination")
		}
		if !strings.EqualFold(discoveryHostname(host), discoveryHostname(allowedHost)) {
			return nil, fmt.Errorf("blocked unconfigured HTTP destination")
		}
		if _, err := strconv.Atoi(portText); err != nil {
			return nil, fmt.Errorf("invalid HTTP destination port")
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(pinnedIP, portText))
	}
}

func discoveryHostHeader(parsed *url.URL, host string) string {
	portText := parsed.Port()
	if portText == "" {
		return discoveryURLHost(host)
	}
	if (parsed.Scheme == "http" && portText == "80") || (parsed.Scheme == "https" && portText == "443") {
		return discoveryURLHost(host)
	}
	return net.JoinHostPort(host, portText)
}

func discoveryURLHost(host string) string {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if parsed := net.ParseIP(host); parsed != nil && strings.Contains(parsed.String(), ":") {
		return "[" + parsed.String() + "]"
	}
	return host
}

func discoveryURLEndpoint(parsed *url.URL) string {
	if parsed == nil {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	portText := parsed.Port()
	if portText == "" {
		switch scheme {
		case "http":
			portText = "80"
		case "https":
			portText = "443"
		}
	}
	if portNumber, err := strconv.Atoi(portText); err != nil || portNumber < 1 || portNumber > 65535 {
		return ""
	}
	return scheme + ":" + portText
}

func discoveryRedirectEndpointAllowed(initialEndpoint string, destination *url.URL, via []*http.Request) bool {
	destinationEndpoint := discoveryURLEndpoint(destination)
	if initialEndpoint == "" || destinationEndpoint == "" {
		return false
	}
	if len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "https") &&
		strings.EqualFold(destination.Scheme, "http") {
		return false
	}
	if destinationEndpoint == initialEndpoint {
		return true
	}
	return initialEndpoint == "http:80" && destinationEndpoint == "https:443"
}

func discoveryTLSObservation(state *tls.ConnectionState, serverName string) *TLSObservation {
	observation := &TLSObservation{
		Version:            discoveryTLSVersion(state.Version),
		CipherSuite:        tls.CipherSuiteName(state.CipherSuite),
		NegotiatedProtocol: state.NegotiatedProtocol,
		ServerName:         serverName,
	}
	if len(state.PeerCertificates) == 0 {
		observation.VerificationError = "server supplied no certificate"
		return observation
	}
	leaf := state.PeerCertificates[0]
	observation.Subject = leaf.Subject.String()
	observation.Issuer = leaf.Issuer.String()
	observation.SerialNumber = leaf.SerialNumber.Text(16)
	observation.NotBefore = leaf.NotBefore.UTC()
	observation.NotAfter = leaf.NotAfter.UTC()
	observation.DNSNames = append([]string(nil), leaf.DNSNames...)
	intermediates := x509.NewCertPool()
	for _, certificate := range state.PeerCertificates[1:] {
		intermediates.AddCert(certificate)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       serverName,
		Intermediates: intermediates,
	})
	if err == nil {
		observation.Verified = true
	} else {
		observation.VerificationError = sanitizeDiscoveryError(err.Error())
	}
	return observation
}

func discoveryTLSVersion(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return ""
	}
}

func discoveryAllowedHeaders(headers http.Header) map[string]string {
	allowed := []string{
		"Cache-Control",
		"Content-Language",
		"Content-Type",
		"Server",
		"Via",
		"X-Generator",
		"X-Powered-By",
	}
	result := map[string]string{}
	for _, name := range allowed {
		if value := strings.TrimSpace(headers.Get(name)); value != "" {
			result[name] = discoveryCleanLabel(value, 256)
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func discoveryHTMLTitle(body []byte) string {
	match := discoveryTitleRE.FindSubmatch(body)
	if len(match) < 2 {
		return ""
	}
	title := html.UnescapeString(string(match[1]))
	title = discoverySpaceRE.ReplaceAllString(title, " ")
	return discoveryCleanLabel(title, 200)
}

func discoveryTechnologyFingerprints(headers map[string]string, body []byte) []string {
	headerText := strings.ToLower(headers["Server"] + " " + headers["X-Powered-By"] + " " + headers["X-Generator"])
	bodyText := strings.ToLower(string(body))
	var technologies []string
	addIf := func(condition bool, name string) {
		if condition {
			technologies = append(technologies, name)
		}
	}
	addIf(strings.Contains(headerText, "nginx"), "nginx")
	addIf(strings.Contains(headerText, "apache"), "Apache HTTP Server")
	addIf(strings.Contains(headerText, "caddy"), "Caddy")
	addIf(strings.Contains(headerText, "cloudflare"), "Cloudflare")
	addIf(strings.Contains(headerText, "microsoft-iis"), "Microsoft IIS")
	addIf(strings.Contains(headerText, "php"), "PHP")
	addIf(strings.Contains(headerText, "asp.net"), "ASP.NET")
	addIf(strings.Contains(headerText, "express"), "Express")
	addIf(strings.Contains(headerText, "grafana") || strings.Contains(bodyText, "grafana_boot_data"), "Grafana")
	addIf(strings.Contains(bodyText, "wp-content/") || strings.Contains(bodyText, "wp-includes/"), "WordPress")
	addIf(strings.Contains(bodyText, "/bitrix/") || strings.Contains(bodyText, "bx.setcsslist"), "1C-Bitrix")
	addIf(strings.Contains(bodyText, `name="generator"`) && strings.Contains(bodyText, "drupal"), "Drupal")
	addIf(strings.Contains(bodyText, "prometheus time series collection and processing server"), "Prometheus")
	return discoveryUniqueTrimmed(technologies)
}

type discoveryTCPJob struct {
	target  TCPProbeTargetConfig
	address discoveryAddress
	now     time.Time
	error   string
}

func sortDiscoveryTCPJobs(jobs []discoveryTCPJob) {
	sort.Slice(jobs, func(i, j int) bool {
		return discoveryTCPJobKey(jobs[i]) < discoveryTCPJobKey(jobs[j])
	})
}

func discoveryTCPJobKey(job discoveryTCPJob) string {
	return strings.Join([]string{
		strings.ToLower(strings.TrimSpace(job.target.Name)),
		strings.ToLower(strings.TrimSpace(job.target.Host)),
		strconv.Itoa(job.target.Port),
		strings.TrimSpace(job.address.ip),
		strings.ToLower(strings.TrimSpace(job.address.resolver)),
		strings.ToLower(strings.TrimSpace(job.address.resolverAddress)),
		strings.ToLower(strings.TrimSpace(job.error)),
	}, "\x00")
}

func buildDiscoveryTCPJobs(targets []TCPProbeTargetConfig, cfg DiscoveryConfig, dnsIndex map[string]DNSObservation, now time.Time) []discoveryTCPJob {
	jobs, _ := buildDiscoveryTCPJobsCapped(targets, cfg, dnsIndex, now, 0)
	return jobs
}

func buildDiscoveryTCPJobsCapped(
	targets []TCPProbeTargetConfig,
	cfg DiscoveryConfig,
	dnsIndex map[string]DNSObservation,
	now time.Time,
	limit int,
) ([]discoveryTCPJob, bool) {
	var jobs []discoveryTCPJob
	targets = append([]TCPProbeTargetConfig(nil), targets...)
	sort.Slice(targets, func(i, j int) bool {
		return discoveryTCPTargetSortKey(targets[i]) < discoveryTCPTargetSortKey(targets[j])
	})
	appendJob := func(job discoveryTCPJob) bool {
		if limit > 0 && len(jobs) >= limit {
			return false
		}
		jobs = append(jobs, job)
		return true
	}
	limitReached := false
targetLoop:
	for _, target := range targets {
		if target.Port < 1 || target.Port > 65535 || target.Host == "" {
			if !appendJob(discoveryTCPJob{target: target, now: now, error: "invalid explicit TCP target"}) {
				limitReached = true
				break targetLoop
			}
			continue
		}
		addresses := configuredDiscoveryAddresses(target.Addresses)
		if net.ParseIP(target.Host) != nil {
			addresses = append(addresses, discoveryAddress{ip: target.Host, resolver: "literal", explicit: true})
		}
		resolvers, _ := selectDiscoveryResolvers(cfg.DNSResolvers, target.Resolvers)
		for _, resolver := range resolvers {
			observation, ok := dnsIndex[discoveryDNSIndexKey(target.Host, resolver.Name, resolver.Address)]
			if !ok {
				continue
			}
			for _, address := range append(append([]string(nil), observation.A...), observation.AAAA...) {
				addresses = append(addresses, discoveryAddress{
					ip:              address,
					resolver:        observation.Resolver,
					resolverAddress: observation.ResolverAddress,
				})
			}
		}
		addresses = filterDiscoveryAddresses(
			addresses,
			target.AllowCIDRs,
			target.DenyCIDRs,
			target.AllowSpecialAddresses,
		)
		addresses = uniqueDiscoveryAddresses(addresses, cfg.MaxAddressesPerName)
		if len(addresses) == 0 {
			if !appendJob(discoveryTCPJob{target: target, now: now, error: "no resolved or configured address"}) {
				limitReached = true
				break targetLoop
			}
			continue
		}
		for _, address := range addresses {
			if !appendJob(discoveryTCPJob{target: target, address: address, now: now}) {
				limitReached = true
				break targetLoop
			}
		}
	}
	return jobs, limitReached
}

func discoveryTCPTargetSortKey(target TCPProbeTargetConfig) string {
	return strings.Join([]string{
		strings.ToLower(strings.TrimSpace(target.Name)),
		strings.ToLower(strings.TrimSpace(target.Host)),
		strconv.Itoa(target.Port),
		strings.Join(target.Resolvers, ","),
		strings.Join(target.Addresses, ","),
	}, "\x00")
}

func probeDiscoveryTCP(job discoveryTCPJob, cfg DiscoveryConfig) TCPProbeObservation {
	observation := TCPProbeObservation{
		Target:          job.target.Name,
		Vantage:         cfg.Vantage,
		Host:            job.target.Host,
		Port:            job.target.Port,
		ResolvedIP:      job.address.ip,
		Resolver:        job.address.resolver,
		ResolverAddress: job.address.resolverAddress,
		ObservedAt:      job.now,
	}
	if job.error != "" {
		observation.Error = sanitizeDiscoveryError(job.error)
		return observation
	}
	if net.ParseIP(job.address.ip) == nil {
		observation.Error = "invalid TCP address"
		return observation
	}
	started := time.Now()
	connection, err := net.DialTimeout("tcp", net.JoinHostPort(job.address.ip, strconv.Itoa(job.target.Port)), time.Duration(cfg.TCPTimeoutMilliseconds)*time.Millisecond)
	observation.LatencyMillis = time.Since(started).Milliseconds()
	if err != nil {
		observation.Error = sanitizeDiscoveryError(err.Error())
		return observation
	}
	observation.Reachable = true
	_ = connection.Close()
	return observation
}

func configuredDiscoveryAddresses(addresses []string) []discoveryAddress {
	result := make([]discoveryAddress, 0, len(addresses))
	for _, address := range addresses {
		if parsed := net.ParseIP(strings.TrimSpace(address)); parsed != nil {
			result = append(result, discoveryAddress{ip: parsed.String(), resolver: "configured", explicit: true})
		}
	}
	return result
}

func filterDiscoveryAddresses(addresses []discoveryAddress, allowCIDRs, denyCIDRs []string, allowSpecial bool) []discoveryAddress {
	allowedNets := parseDiscoveryCIDRs(allowCIDRs)
	deniedNets := parseDiscoveryCIDRs(denyCIDRs)
	result := make([]discoveryAddress, 0, len(addresses))
	for _, address := range addresses {
		ip := net.ParseIP(strings.TrimSpace(address.ip))
		if ip == nil || discoveryIPInNets(ip, deniedNets) {
			continue
		}
		if len(allowedNets) > 0 && !discoveryIPInNets(ip, allowedNets) && !address.explicit {
			continue
		}
		if !address.explicit && !allowSpecial && discoverySpecialAddress(ip) && !discoveryIPInNets(ip, allowedNets) {
			continue
		}
		address.ip = ip.String()
		result = append(result, address)
	}
	return result
}

func discoverySpecialAddress(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsUnspecified() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		return ipv4[0] == 0 || ipv4[0] >= 240
	}
	return false
}

func discoveryIPInNets(ip net.IP, networks []*net.IPNet) bool {
	for _, network := range networks {
		if network != nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func parseDiscoveryCIDRs(values []string) []*net.IPNet {
	result := make([]*net.IPNet, 0, len(values))
	for _, value := range values {
		_, network, err := net.ParseCIDR(value)
		if err == nil {
			result = append(result, network)
		}
	}
	return result
}

func uniqueDiscoveryAddresses(addresses []discoveryAddress, limit int) []discoveryAddress {
	seen := map[string]bool{}
	perResolver := map[string]int{}
	result := make([]discoveryAddress, 0, len(addresses))
	for _, address := range addresses {
		parsed := net.ParseIP(strings.TrimSpace(address.ip))
		if parsed == nil {
			continue
		}
		address.ip = parsed.String()
		resolverKey := strings.ToLower(strings.TrimSpace(address.resolver)) + "\x00" +
			strings.ToLower(strings.TrimSpace(address.resolverAddress))
		key := resolverKey + "\x00" + address.ip
		if seen[key] {
			continue
		}
		if limit > 0 && perResolver[resolverKey] >= limit {
			continue
		}
		seen[key] = true
		perResolver[resolverKey]++
		result = append(result, address)
	}
	return result
}

func collectDiscoveryVHosts(cfg DiscoveryConfig) ([]VHostObservation, []string) {
	paths, errorsFound := expandDiscoveryConfigGlobs(cfg.VHostConfigGlobs, cfg.MaxVHostFiles)
	var observations []VHostObservation
	for _, configPath := range paths {
		info, err := os.Stat(configPath)
		if err != nil {
			errorsFound = append(errorsFound, sanitizeDiscoveryError(err.Error()))
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > cfg.MaxVHostConfigBytesPerFile {
			errorsFound = append(errorsFound, sanitizeDiscoveryError("vhost config exceeds configured read limit: "+configPath))
			continue
		}
		file, err := os.Open(configPath)
		if err != nil {
			errorsFound = append(errorsFound, sanitizeDiscoveryError(err.Error()))
			continue
		}
		content, readErr := io.ReadAll(io.LimitReader(file, cfg.MaxVHostConfigBytesPerFile+1))
		_ = file.Close()
		if readErr != nil {
			errorsFound = append(errorsFound, sanitizeDiscoveryError(readErr.Error()))
			continue
		}
		if int64(len(content)) > cfg.MaxVHostConfigBytesPerFile {
			errorsFound = append(errorsFound, sanitizeDiscoveryError("vhost config exceeds configured read limit: "+configPath))
			continue
		}
		observations = append(observations, parseDiscoveryNginxVHosts(configPath, string(content))...)
		observations = append(observations, parseDiscoveryApacheVHosts(configPath, string(content))...)
	}
	sort.Slice(observations, func(i, j int) bool {
		left := observations[i].ConfigPath + "\x00" + observations[i].Server + "\x00" + strings.Join(observations[i].Names, ",")
		right := observations[j].ConfigPath + "\x00" + observations[j].Server + "\x00" + strings.Join(observations[j].Names, ",")
		return left < right
	})
	return observations, discoveryUniqueTrimmed(errorsFound)
}

func expandDiscoveryConfigGlobs(patterns []string, limit int) ([]string, []string) {
	var result []string
	var errorsFound []string
	seen := map[string]bool{}
	for _, pattern := range patterns {
		pattern = filepath.Clean(strings.TrimSpace(pattern))
		if pattern == "" || pattern == "." {
			continue
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			errorsFound = append(errorsFound, sanitizeDiscoveryError(err.Error()))
			continue
		}
		for _, match := range matches {
			clean := filepath.Clean(match)
			if seen[clean] {
				continue
			}
			seen[clean] = true
			result = append(result, clean)
			if len(result) >= limit {
				sort.Strings(result)
				return result, append(errorsFound, "vhost file limit reached")
			}
		}
	}
	sort.Strings(result)
	return result, errorsFound
}

func parseDiscoveryNginxVHosts(configPath, content string) []VHostObservation {
	content = stripDiscoveryConfigComments(content)
	blocks := discoveryNamedBraceBlocks(content, "server")
	var observations []VHostObservation
	for _, block := range blocks {
		names := discoveryDirectiveTokens(block, "server_name")
		listenDirectives := discoveryDirectiveValues(block, "listen")
		var listen []string
		tlsEnabled := regexp.MustCompile(`(?i)\bssl_certificate\b`).MatchString(block)
		for _, value := range listenDirectives {
			fields := strings.Fields(value)
			if len(fields) == 0 {
				continue
			}
			for index := range fields {
				fields[index] = strings.Trim(fields[index], `"'`)
			}
			listen = append(listen, strings.Join(fields, " "))
			for _, field := range fields[1:] {
				if strings.EqualFold(field, "ssl") {
					tlsEnabled = true
				}
			}
		}
		var documentRoot string
		if roots := discoveryDirectiveValues(block, "root"); len(roots) > 0 {
			documentRoot = discoveryCleanPathValue(roots[0])
		}
		var upstreams []string
		for _, directive := range []string{"proxy_pass", "fastcgi_pass", "uwsgi_pass", "grpc_pass"} {
			for _, value := range discoveryDirectiveValues(block, directive) {
				fields := strings.Fields(value)
				if len(fields) > 0 {
					upstreams = append(upstreams, sanitizeDiscoveryEndpoint(fields[0]))
				}
			}
		}
		if len(names) == 0 && len(listen) == 0 {
			continue
		}
		observations = append(observations, VHostObservation{
			Server:       "nginx",
			ConfigPath:   configPath,
			Names:        discoveryUniqueTrimmed(names),
			Listen:       discoveryUniqueTrimmed(listen),
			DocumentRoot: documentRoot,
			Upstreams:    discoveryUniqueTrimmed(upstreams),
			TLS:          tlsEnabled,
		})
	}
	return observations
}

func parseDiscoveryApacheVHosts(configPath, content string) []VHostObservation {
	content = stripDiscoveryConfigComments(content)
	openRE := regexp.MustCompile(`(?is)<VirtualHost\s+([^>]+)>`)
	closeRE := regexp.MustCompile(`(?is)</VirtualHost\s*>`)
	var observations []VHostObservation
	offset := 0
	for offset < len(content) {
		open := openRE.FindStringSubmatchIndex(content[offset:])
		if open == nil {
			break
		}
		openStart := offset + open[0]
		bodyStart := offset + open[1]
		listenSpec := content[offset+open[2] : offset+open[3]]
		closeMatch := closeRE.FindStringIndex(content[bodyStart:])
		if closeMatch == nil {
			break
		}
		bodyEnd := bodyStart + closeMatch[0]
		blockEnd := bodyStart + closeMatch[1]
		block := content[bodyStart:bodyEnd]
		_ = openStart
		names := append(discoveryApacheDirectiveTokens(block, "ServerName"), discoveryApacheDirectiveTokens(block, "ServerAlias")...)
		listen := discoveryUniqueTrimmed(strings.Fields(listenSpec))
		var documentRoot string
		if values := discoveryApacheDirectiveValues(block, "DocumentRoot"); len(values) > 0 {
			documentRoot = discoveryCleanPathValue(values[0])
		}
		var upstreams []string
		for _, value := range discoveryApacheDirectiveValues(block, "ProxyPass") {
			fields := strings.Fields(value)
			if len(fields) > 1 {
				upstreams = append(upstreams, sanitizeDiscoveryEndpoint(fields[1]))
			} else if len(fields) == 1 {
				upstreams = append(upstreams, sanitizeDiscoveryEndpoint(fields[0]))
			}
		}
		tlsEnabled := regexp.MustCompile(`(?im)^\s*SSLEngine\s+on\b`).MatchString(block)
		observations = append(observations, VHostObservation{
			Server:       "apache",
			ConfigPath:   configPath,
			Names:        discoveryUniqueTrimmed(names),
			Listen:       listen,
			DocumentRoot: documentRoot,
			Upstreams:    discoveryUniqueTrimmed(upstreams),
			TLS:          tlsEnabled,
		})
		offset = blockEnd
	}
	return observations
}

func stripDiscoveryConfigComments(content string) string {
	var builder strings.Builder
	builder.Grow(len(content))
	quote := rune(0)
	escaped := false
	inComment := false
	for _, character := range content {
		if inComment {
			if character == '\n' {
				inComment = false
				builder.WriteRune(character)
			}
			continue
		}
		if escaped {
			escaped = false
			builder.WriteRune(character)
			continue
		}
		if character == '\\' && quote != 0 {
			escaped = true
			builder.WriteRune(character)
			continue
		}
		if quote != 0 {
			if character == quote {
				quote = 0
			}
			builder.WriteRune(character)
			continue
		}
		if character == '\'' || character == '"' {
			quote = character
			builder.WriteRune(character)
			continue
		}
		if character == '#' {
			inComment = true
			continue
		}
		builder.WriteRune(character)
	}
	return builder.String()
}

func discoveryNamedBraceBlocks(content, name string) []string {
	pattern := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(name) + `\s*\{`)
	var blocks []string
	searchAt := 0
	for searchAt < len(content) {
		match := pattern.FindStringIndex(content[searchAt:])
		if match == nil {
			break
		}
		start := searchAt + match[0]
		open := searchAt + match[1] - 1
		depth := 0
		quote := byte(0)
		escaped := false
		end := -1
		for index := open; index < len(content); index++ {
			character := content[index]
			if escaped {
				escaped = false
				continue
			}
			if character == '\\' && quote != 0 {
				escaped = true
				continue
			}
			if quote != 0 {
				if character == quote {
					quote = 0
				}
				continue
			}
			if character == '\'' || character == '"' {
				quote = character
				continue
			}
			switch character {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					end = index + 1
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			break
		}
		blocks = append(blocks, content[start:end])
		searchAt = end
	}
	return blocks
}

func discoveryDirectiveValues(block, directive string) []string {
	pattern := regexp.MustCompile(`(?im)^\s*` + regexp.QuoteMeta(directive) + `\s+([^;]+);`)
	matches := pattern.FindAllStringSubmatch(block, -1)
	result := make([]string, 0, len(matches))
	for _, match := range matches {
		if len(match) > 1 {
			result = append(result, strings.TrimSpace(match[1]))
		}
	}
	return result
}

func discoveryDirectiveTokens(block, directive string) []string {
	var result []string
	for _, value := range discoveryDirectiveValues(block, directive) {
		for _, token := range strings.Fields(value) {
			token = strings.Trim(token, `"'`)
			if token != "" && !strings.HasPrefix(token, "$") {
				result = append(result, token)
			}
		}
	}
	return result
}

func discoveryApacheDirectiveValues(block, directive string) []string {
	pattern := regexp.MustCompile(`(?im)^\s*` + regexp.QuoteMeta(directive) + `\s+(.+?)\s*$`)
	matches := pattern.FindAllStringSubmatch(block, -1)
	result := make([]string, 0, len(matches))
	for _, match := range matches {
		if len(match) > 1 {
			result = append(result, strings.TrimSpace(match[1]))
		}
	}
	return result
}

func discoveryApacheDirectiveTokens(block, directive string) []string {
	var result []string
	for _, value := range discoveryApacheDirectiveValues(block, directive) {
		for _, token := range strings.Fields(value) {
			token = strings.Trim(token, `"'`)
			if token != "" {
				result = append(result, token)
			}
		}
	}
	return result
}

func discoveryCleanPathValue(value string) string {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return ""
	}
	return discoveryCleanLabel(strings.Trim(fields[0], `"'`), 512)
}

func sanitizeDiscoveryEndpoint(value string) string {
	value = strings.TrimSpace(strings.Trim(value, `"'`))
	if parsed, err := url.Parse(value); err == nil && parsed.Scheme != "" {
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		parsed.Fragment = ""
		return discoveryCleanLabel(parsed.String(), 512)
	}
	if index := strings.IndexByte(value, '?'); index >= 0 {
		value = value[:index]
	}
	return discoveryCleanLabel(value, 512)
}

func autoDiscoverySiteTargets(vhosts []VHostObservation, listeners []Listener, paths []string) []SiteTargetConfig {
	var targets []SiteTargetConfig
	for _, vhost := range vhosts {
		ports := discoveryVHostPorts(vhost)
		if len(ports) == 0 {
			if vhost.TLS {
				ports = []int{443}
			} else {
				ports = []int{80}
			}
		}
		for _, name := range vhost.Names {
			name = discoveryHostname(name)
			if !isDiscoveryProbeableName(name) {
				continue
			}
			for _, portNumber := range ports {
				scheme := "http"
				if discoveryVHostPortTLS(vhost, portNumber) {
					scheme = "https"
				}
				hostPart := name
				if !((scheme == "http" && portNumber == 80) || (scheme == "https" && portNumber == 443)) {
					hostPart = net.JoinHostPort(name, strconv.Itoa(portNumber))
				}
				targets = append(targets, SiteTargetConfig{
					Name:      "vhost:" + name + ":" + strconv.Itoa(portNumber),
					Source:    "local_vhost",
					URL:       scheme + "://" + hostPart + "/",
					Host:      name,
					Addresses: discoveryListenerAddresses(listeners, vhost, portNumber),
					Paths:     append([]string(nil), paths...),
				})
			}
		}
	}
	return targets
}

func mergeDiscoverySiteTargets(configured, automatic []SiteTargetConfig) []SiteTargetConfig {
	result := make([]SiteTargetConfig, 0, len(configured)+len(automatic))
	for _, target := range configured {
		result = append(result, target)
	}
	automaticIndex := map[string]int{}
	for _, target := range automatic {
		key := discoverySiteTargetKey(target)
		matchedConfigured := false
		for index := range configured {
			if key == "" || discoverySiteTargetKey(result[index]) != key {
				continue
			}
			result[index].Addresses = discoveryUniqueTrimmed(append(result[index].Addresses, target.Addresses...))
			matchedConfigured = true
		}
		if matchedConfigured {
			continue
		}
		if existingIndex, ok := automaticIndex[key]; key != "" && ok {
			existing := &result[existingIndex]
			existing.Addresses = discoveryUniqueTrimmed(append(existing.Addresses, target.Addresses...))
			existing.Paths = discoveryUniqueTrimmed(append(existing.Paths, target.Paths...))
			continue
		}
		if key != "" {
			automaticIndex[key] = len(result)
		}
		result = append(result, target)
	}
	return result
}

func discoverySiteTargetKey(target SiteTargetConfig) string {
	parsed, err := url.Parse(target.URL)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	return strings.ToLower(parsed.Scheme + "\x00" + discoverySiteHost(target) + "\x00" + parsed.Port())
}

func discoverySiteHost(target SiteTargetConfig) string {
	if host := discoveryHostname(target.Host); host != "" {
		return host
	}
	parsed, err := url.Parse(target.URL)
	if err != nil {
		return ""
	}
	return discoveryHostname(parsed.Hostname())
}

func discoveryVHostPorts(vhost VHostObservation) []int {
	var ports []string
	for _, listen := range vhost.Listen {
		if portNumber := discoveryListenPort(listen); portNumber > 0 {
			ports = append(ports, strconv.Itoa(portNumber))
		}
	}
	var result []int
	for _, portText := range discoveryUniqueTrimmed(ports) {
		portNumber, _ := strconv.Atoi(portText)
		if portNumber > 0 {
			result = append(result, portNumber)
		}
	}
	return result
}

func discoveryVHostPortTLS(vhost VHostObservation, portNumber int) bool {
	matchedListen := false
	for _, listen := range vhost.Listen {
		if discoveryListenPort(listen) != portNumber {
			continue
		}
		matchedListen = true
		if discoveryListenTLS(listen) {
			return true
		}
	}
	if !vhost.TLS {
		return false
	}
	if !strings.EqualFold(vhost.Server, "nginx") {
		return true
	}
	return matchedListen && len(discoveryVHostPorts(vhost)) == 1
}

func discoveryListenTLS(value string) bool {
	fields := strings.Fields(strings.ToLower(value))
	for _, field := range fields[1:] {
		if field == "ssl" || field == "quic" {
			return true
		}
	}
	return false
}

func discoveryListenPort(value string) int {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return 0
	}
	value = strings.TrimSpace(fields[0])
	if value == "" || strings.HasPrefix(value, "unix:") {
		return 0
	}
	if portNumber, err := strconv.Atoi(value); err == nil && portNumber > 0 && portNumber <= 65535 {
		return portNumber
	}
	if _, portText, err := net.SplitHostPort(value); err == nil {
		portNumber, _ := strconv.Atoi(portText)
		return portNumber
	}
	if index := strings.LastIndex(value, ":"); index >= 0 {
		portNumber, _ := strconv.Atoi(strings.TrimSpace(value[index+1:]))
		return portNumber
	}
	return 0
}

func discoveryListenerAddresses(listeners []Listener, vhost VHostObservation, portNumber int) []string {
	var result []string
	for _, listener := range listeners {
		if listener.Port != portNumber || !strings.EqualFold(listener.Protocol, "tcp") ||
			!discoveryVHostMatchesListener(vhost, listener) {
			continue
		}
		address := strings.TrimSpace(strings.SplitN(listener.BindIP, "%", 2)[0])
		switch address {
		case "", "0.0.0.0", "*":
			address = "127.0.0.1"
		case "::", "[::]":
			address = "::1"
		}
		if parsed := net.ParseIP(strings.Trim(address, "[]")); parsed != nil {
			result = append(result, parsed.String())
		}
	}
	return discoveryUniqueTrimmed(result)
}

func discoveryVHostMatchesListener(vhost VHostObservation, listener Listener) bool {
	if !strings.EqualFold(listener.Protocol, "tcp") {
		return false
	}
	for _, listen := range vhost.Listen {
		if discoveryListenPort(listen) != listener.Port {
			continue
		}
		configAddress := discoveryListenAddress(listen)
		listenerAddress := discoveryNormalizedBindAddress(listener.BindIP)
		if discoveryWildcardBindAddress(configAddress) || discoveryWildcardBindAddress(listenerAddress) {
			return true
		}
		configIP := net.ParseIP(configAddress)
		listenerIP := net.ParseIP(listenerAddress)
		if configIP != nil && listenerIP != nil && configIP.Equal(listenerIP) {
			return true
		}
		if strings.EqualFold(configAddress, listenerAddress) {
			return true
		}
	}
	return false
}

func discoveryListenAddress(value string) string {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return ""
	}
	value = strings.Trim(strings.TrimSpace(fields[0]), `"'`)
	if _, err := strconv.Atoi(value); err == nil {
		return "*"
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		return discoveryNormalizedBindAddress(host)
	}
	if index := strings.LastIndex(value, ":"); index >= 0 {
		return discoveryNormalizedBindAddress(value[:index])
	}
	return discoveryNormalizedBindAddress(value)
}

func discoveryNormalizedBindAddress(value string) string {
	value = strings.TrimSpace(strings.SplitN(value, "%", 2)[0])
	value = strings.Trim(value, "[]")
	if parsed := net.ParseIP(value); parsed != nil {
		return parsed.String()
	}
	return strings.ToLower(value)
}

func discoveryWildcardBindAddress(value string) bool {
	switch discoveryNormalizedBindAddress(value) {
	case "", "*", "0.0.0.0", "::":
		return true
	default:
		return false
	}
}

func isDiscoveryProbeableName(name string) bool {
	if name == "" || name == "_" || net.ParseIP(name) != nil {
		return false
	}
	if strings.ContainsAny(name, "*?$") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	return isDiscoveryDNSName(name)
}

func collectDiscoveryApplications(listeners []Listener, vhosts []VHostObservation, procRoot string) []ApplicationObservation {
	result := make([]ApplicationObservation, 0, len(listeners))
	unitCache := map[int]string{}
	for _, listener := range listeners {
		var vhostNames []string
		for _, vhost := range vhosts {
			if discoveryVHostMatchesListener(vhost, listener) {
				vhostNames = append(vhostNames, vhost.Names...)
			}
		}
		vhostNames = discoveryUniqueTrimmed(vhostNames)
		if !isDiscoveryApplicationListener(listener, len(vhostNames) > 0) {
			continue
		}
		unit := ""
		if listener.PID > 0 {
			if cached, ok := unitCache[listener.PID]; ok {
				unit = cached
			} else {
				unit = discoverySystemdUnitForPID(procRoot, listener.PID)
				unitCache[listener.PID] = unit
			}
		}
		result = append(result, ApplicationObservation{
			ProcessName: listener.ProcessName,
			PID:         listener.PID,
			SystemdUnit: unit,
			Protocol:    listener.Protocol,
			BindIP:      listener.BindIP,
			Port:        listener.Port,
			VHosts:      vhostNames,
		})
	}
	sort.Slice(result, func(i, j int) bool {
		left := fmt.Sprintf("%05d\x00%s\x00%05d\x00%s", result[i].PID, result[i].Protocol, result[i].Port, result[i].BindIP)
		right := fmt.Sprintf("%05d\x00%s\x00%05d\x00%s", result[j].PID, result[j].Protocol, result[j].Port, result[j].BindIP)
		return left < right
	})
	return result
}

func isDiscoveryApplicationListener(listener Listener, hasVHost bool) bool {
	if hasVHost {
		return true
	}
	processPath := strings.TrimSpace(listener.ProcessName)
	if processPath == "" {
		return false
	}
	process := strings.ToLower(strings.TrimSuffix(filepath.Base(processPath), ".exe"))
	switch process {
	case "sshd", "systemd", "systemd-resolved", "systemd-networkd", "systemd-timesyncd",
		"chronyd", "ntpd", "avahi-daemon", "rpcbind", "dbus-daemon", "polkitd",
		"systemd-journald", "systemd-udevd", "rsyslogd", "wininit", "services", "svchost",
		"system", "idle", "kernel":
		return false
	default:
		return true
	}
}

func discoverySystemdUnitForPID(procRoot string, pid int) string {
	if pid <= 0 {
		return ""
	}
	cgroupPath := filepath.Join(filepath.Clean(procRoot), strconv.Itoa(pid), "cgroup")
	file, err := os.Open(cgroupPath)
	if err != nil {
		return ""
	}
	content, err := io.ReadAll(io.LimitReader(file, 64*1024))
	_ = file.Close()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(content), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		components := strings.Split(parts[2], "/")
		for index := len(components) - 1; index >= 0; index-- {
			component := strings.TrimSpace(components[index])
			if strings.HasSuffix(component, ".service") {
				return discoveryDecodeSystemdEscape(component)
			}
		}
	}
	return ""
}

func discoveryDecodeSystemdEscape(value string) string {
	escapeRE := regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	return escapeRE.ReplaceAllStringFunc(value, func(match string) string {
		decoded, err := hex.DecodeString(match[2:])
		if err != nil || len(decoded) != 1 {
			return match
		}
		return string(decoded)
	})
}

func sanitizeDiscoveryURL(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil {
		if index := strings.IndexByte(value, '?'); index >= 0 {
			value = value[:index]
		}
		return discoveryCleanLabel(value, 1024)
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	return discoveryCleanLabel(parsed.String(), 1024)
}

func sanitizeDiscoveryError(value string) string {
	value = discoveryURLRE.ReplaceAllStringFunc(value, sanitizeDiscoveryURL)
	value = discoverySecretRE.ReplaceAllString(value, "$1=<redacted>")
	value = discoverySpaceRE.ReplaceAllString(strings.TrimSpace(value), " ")
	return discoveryTruncateRunes(value, 512)
}

func normalizeDiscoveryPaths(values []string) []string {
	var result []string
	for _, value := range values {
		if normalized := normalizeDiscoveryPath(value); normalized != "" {
			result = append(result, normalized)
		}
		if len(result) >= 32 {
			break
		}
	}
	return discoveryUniqueTrimmed(result)
}

func normalizeDiscoveryPath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if parsed, err := url.Parse(value); err == nil {
		if parsed.Path != "" {
			value = parsed.Path
		}
	}
	if !strings.HasPrefix(value, "/") {
		value = "/" + value
	}
	cleaned := path.Clean(value)
	if strings.HasSuffix(value, "/") && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned
}

func normalizeDiscoveryAddresses(values []string, limit int) []string {
	var result []string
	for _, value := range values {
		parsed := net.ParseIP(strings.TrimSpace(value))
		if parsed == nil {
			continue
		}
		result = append(result, parsed.String())
		if len(result) >= limit {
			break
		}
	}
	return discoveryUniqueTrimmed(result)
}

func normalizeDiscoveryCIDRs(values []string, limit int) []string {
	var result []string
	for _, value := range values {
		_, network, err := net.ParseCIDR(strings.TrimSpace(value))
		if err != nil {
			continue
		}
		result = append(result, network.String())
		if limit > 0 && len(result) >= limit {
			break
		}
	}
	return discoveryUniqueTrimmed(result)
}

func normalizeDiscoveryDNSNames(values []string, limit int) []string {
	var result []string
	for _, value := range values {
		name := discoveryHostname(value)
		if name == "" || net.ParseIP(name) != nil || !isDiscoveryDNSName(name) {
			continue
		}
		result = append(result, name)
		if limit > 0 && len(result) >= limit {
			break
		}
	}
	return discoveryUniqueTrimmed(result)
}

func isDiscoveryDNSName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, character := range label {
			if (character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') ||
				character == '-' || character == '_' {
				continue
			}
			return false
		}
	}
	return true
}

func discoveryHostname(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return strings.Trim(strings.TrimSuffix(value, "."), "[]")
}

func discoveryCleanLabel(value string, limit int) string {
	value = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(value, "\x00", ""), "\r", " "))
	value = discoverySpaceRE.ReplaceAllString(value, " ")
	return discoveryTruncateRunes(value, limit)
}

func discoveryTruncateRunes(value string, limit int) string {
	if limit <= 0 {
		return value
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

func discoveryUniqueTrimmed(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func discoveryLimitStrings(values []string, limit int) []string {
	if limit > 0 && len(values) > limit {
		return append([]string(nil), values[:limit]...)
	}
	return values
}

func discoveryClamp(value, minimum, maximum int) int {
	if value < minimum {
		return minimum
	}
	if value > maximum {
		return maximum
	}
	return value
}

func sortDiscoveryDNS(observations []DNSObservation) {
	sort.Slice(observations, func(i, j int) bool {
		left := observations[i].Name + "\x00" + observations[i].Resolver + "\x00" + observations[i].ResolverAddress
		right := observations[j].Name + "\x00" + observations[j].Resolver + "\x00" + observations[j].ResolverAddress
		return left < right
	})
}

func sortDiscoverySites(observations []SiteObservation) {
	sort.Slice(observations, func(i, j int) bool {
		left := observations[i].Target + "\x00" + observations[i].URL + "\x00" + observations[i].Resolver + "\x00" + observations[i].ResolvedIP
		right := observations[j].Target + "\x00" + observations[j].URL + "\x00" + observations[j].Resolver + "\x00" + observations[j].ResolvedIP
		return left < right
	})
}

func sortDiscoveryTCP(observations []TCPProbeObservation) {
	sort.Slice(observations, func(i, j int) bool {
		left := observations[i].Target + "\x00" + observations[i].Host + "\x00" + fmt.Sprintf("%05d", observations[i].Port) + "\x00" + observations[i].Resolver + "\x00" + observations[i].ResolvedIP
		right := observations[j].Target + "\x00" + observations[j].Host + "\x00" + fmt.Sprintf("%05d", observations[j].Port) + "\x00" + observations[j].Resolver + "\x00" + observations[j].ResolvedIP
		return left < right
	})
}
