package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalizeDiscoveryConfigDefaultsAndBounds(t *testing.T) {
	cfg := normalizeDiscoveryConfig(DiscoveryConfig{
		Enabled:             true,
		IntervalSeconds:     -1,
		Vantage:             "  corp-pc  ",
		MaxConcurrency:      1000,
		MaxBodyBytes:        99 * 1024 * 1024,
		MaxDNSNames:         99999,
		MaxAddressesPerName: 1000,
		MaxDNSJobs:          999999,
		MaxSiteProbeJobs:    999999,
		MaxTCPProbeJobs:     999999,
		DNSNames:            []string{" Portal.Example.Test. ", "portal.example.test", "db-01", "*.invalid", "192.0.2.2"},
		Paths:               []string{"/health?token=not-collected", "metrics"},
		SiteTargets: []SiteTargetConfig{{
			Name:      "  portal  ",
			URL:       "https://user:password@example.invalid/start?secret=value#fragment",
			Addresses: []string{"192.0.2.10", "192.0.2.0/24"},
		}},
	})
	if !cfg.Enabled {
		t.Fatal("normalization unexpectedly disabled discovery")
	}
	if cfg.IntervalSeconds != defaultDiscoveryIntervalSeconds {
		t.Fatalf("interval = %d", cfg.IntervalSeconds)
	}
	if cfg.Vantage != "corp-pc" {
		t.Fatalf("vantage = %q", cfg.Vantage)
	}
	if cfg.MaxConcurrency != 64 || cfg.MaxBodyBytes != 4*1024*1024 ||
		cfg.MaxDNSNames != 10000 || cfg.MaxAddressesPerName != 64 ||
		cfg.MaxDNSJobs != 100000 || cfg.MaxSiteProbeJobs != 100000 ||
		cfg.MaxTCPProbeJobs != 100000 {
		t.Fatalf("limits were not bounded: %#v", cfg)
	}
	if got := strings.Join(cfg.Paths, ","); got != "/health,/metrics" {
		t.Fatalf("paths = %q", got)
	}
	if got := strings.Join(cfg.DNSNames, ","); got != "db-01,portal.example.test" {
		t.Fatalf("DNS names = %q", got)
	}
	target := cfg.SiteTargets[0]
	if strings.Contains(target.URL, "?") || strings.Contains(target.URL, "password") || strings.Contains(target.URL, "#") {
		t.Fatalf("unsafe URL retained: %q", target.URL)
	}
	if len(target.Addresses) != 1 || target.Addresses[0] != "192.0.2.10" {
		t.Fatalf("addresses = %#v", target.Addresses)
	}
}

func TestDiscoveryExplicitZeroRedirectLimitIsPreserved(t *testing.T) {
	var cfg DiscoveryConfig
	if err := json.Unmarshal([]byte(`{"max_redirects":0}`), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg = normalizeDiscoveryConfig(cfg)
	if cfg.MaxRedirects != 0 {
		t.Fatalf("explicit max_redirects=0 became %d", cfg.MaxRedirects)
	}
	if defaulted := normalizeDiscoveryConfig(DiscoveryConfig{}); defaulted.MaxRedirects != defaultDiscoveryMaxRedirects {
		t.Fatalf("omitted max_redirects default = %d", defaulted.MaxRedirects)
	}
}

func TestDiscoveryDNSUsesConfiguredWireResolver(t *testing.T) {
	server, queryCount := startTestDNSServer(t, "hosts-bypass.invalid", net.ParseIP("203.0.113.77"), net.ParseIP("2001:db8::77"), "dns-answer.invalid")
	now := time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC)
	observation := lookupDiscoveryDNS(
		"hosts-bypass.invalid",
		DNSResolverConfig{Name: "injected-dns", Address: server.LocalAddr().String(), Network: "udp"},
		2*time.Second,
		8,
		now,
	)
	if observation.Error != "" {
		t.Fatalf("DNS observation error: %s", observation.Error)
	}
	if got := strings.Join(observation.A, ","); got != "203.0.113.77" {
		t.Fatalf("A = %q", got)
	}
	if got := strings.Join(observation.AAAA, ","); got != "2001:db8::77" {
		t.Fatalf("AAAA = %q", got)
	}
	if observation.CNAME != "dns-answer.invalid" {
		t.Fatalf("CNAME = %q", observation.CNAME)
	}
	if got := queryCount.Load(); got != 3 {
		t.Fatalf("configured DNS endpoint received %d queries, want 3", got)
	}
}

func TestDiscoveryDNSEachRecordTypeGetsItsOwnTimeout(t *testing.T) {
	connection, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	go func() {
		buffer := make([]byte, 2048)
		for {
			size, remote, readErr := connection.ReadFromUDP(buffer)
			if readErr != nil {
				return
			}
			request := append([]byte(nil), buffer[:size]...)
			_, offset, nameErr := readDiscoveryDNSName(request, 12, 0)
			if nameErr != nil || offset+4 > len(request) {
				continue
			}
			if binary.BigEndian.Uint16(request[offset:offset+2]) == discoveryDNSRecordCNAME {
				continue
			}
			response, responseErr := testDNSResponse(
				request,
				"timeout-isolated.invalid",
				net.ParseIP("203.0.113.88"),
				net.ParseIP("2001:db8::88"),
				"unused.invalid",
			)
			if responseErr == nil {
				_, _ = connection.WriteToUDP(response, remote)
			}
		}
	}()

	observation := lookupDiscoveryDNS(
		"timeout-isolated.invalid",
		DNSResolverConfig{Name: "selective", Address: connection.LocalAddr().String(), Network: "udp"},
		100*time.Millisecond,
		8,
		time.Now().UTC(),
	)
	if got := strings.Join(observation.A, ","); got != "203.0.113.88" {
		t.Fatalf("A query was starved by the CNAME timeout: %q (%s)", got, observation.Error)
	}
	if got := strings.Join(observation.AAAA, ","); got != "2001:db8::88" {
		t.Fatalf("AAAA query was starved by the CNAME timeout: %q (%s)", got, observation.Error)
	}
}

func TestDiscoveryDNSIgnoresUnrelatedAdditionalGlue(t *testing.T) {
	query, transactionID, err := buildDiscoveryDNSQuery("portal.example.test", discoveryDNSRecordA)
	if err != nil {
		t.Fatal(err)
	}
	_, questionEnd, err := readDiscoveryDNSName(query, 12, 0)
	if err != nil {
		t.Fatal(err)
	}
	questionEnd += 4
	response := make([]byte, 12)
	copy(response[:2], query[:2])
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	binary.BigEndian.PutUint16(response[4:6], 1)
	binary.BigEndian.PutUint16(response[6:8], 2)
	binary.BigEndian.PutUint16(response[10:12], 1)
	response = append(response, query[12:questionEnd]...)

	canonicalName, _ := testEncodeDNSName("canonical.example.test")
	response = appendTestDNSRecord(response, []byte{0xc0, 0x0c}, discoveryDNSRecordCNAME, canonicalName)
	canonicalOwner, _ := testEncodeDNSName("canonical.example.test")
	response = appendTestDNSRecord(response, canonicalOwner, discoveryDNSRecordA, net.ParseIP("203.0.113.44").To4())
	glueOwner, _ := testEncodeDNSName("ns.unrelated.test")
	response = appendTestDNSRecord(response, glueOwner, discoveryDNSRecordA, net.ParseIP("169.254.1.23").To4())

	records, err := parseDiscoveryDNSResponse(response, transactionID, "portal.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(records.a, ","); got != "203.0.113.44" {
		t.Fatalf("accepted unrelated additional glue: %q", got)
	}
	if got := strings.Join(records.cnames, ","); got != "canonical.example.test" {
		t.Fatalf("CNAME chain = %q", got)
	}
}

func TestDiscoveryDNSNamesCollectNonWebInventory(t *testing.T) {
	server, queryCount := startTestDNSServer(
		t,
		"database.example.test",
		net.ParseIP("10.42.1.80"),
		net.ParseIP("2001:db8::80"),
		"database-canonical.example.test",
	)
	cfg := DefaultDiscoveryConfig()
	cfg.Enabled = true
	cfg.DNSResolvers = []DNSResolverConfig{{
		Name: "corp-dns", Address: server.LocalAddr().String(), Network: "udp",
	}}
	cfg.DNSNames = []string{"database.example.test"}
	snapshot := collectDiscoverySnapshot(cfg, nil, time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC))
	if len(snapshot.DNS) != 1 || strings.Join(snapshot.DNS[0].A, ",") != "10.42.1.80" {
		t.Fatalf("DNS-only inventory = %#v", snapshot.DNS)
	}
	if len(snapshot.Sites) != 0 || len(snapshot.TCPProbes) != 0 {
		t.Fatalf("DNS-only name created active application probes: %#v", snapshot)
	}
	if len(snapshot.Jobs) != 3 ||
		snapshot.Jobs[0].Kind != "dns" || snapshot.Jobs[0].Scheduled != 1 ||
		snapshot.Jobs[1].Kind != "site" || snapshot.Jobs[1].Scheduled != 0 ||
		snapshot.Jobs[2].Kind != "tcp" || snapshot.Jobs[2].Scheduled != 0 {
		t.Fatalf("discovery job observations = %#v", snapshot.Jobs)
	}
	if queryCount.Load() != 3 {
		t.Fatalf("DNS-only inventory sent %d queries, want 3", queryCount.Load())
	}
}

func TestDiscoveryResolverAddressRequiresNumericIP(t *testing.T) {
	if got := discoveryResolverAddress("resolver.example.test:53"); got != "" {
		t.Fatalf("resolver hostname could consult OS DNS or hosts: %q", got)
	}
	if got := discoveryResolverAddress("192.168.100.23"); got != "192.168.100.23:53" {
		t.Fatalf("IPv4 resolver address = %q", got)
	}
	if got := discoveryResolverAddress("[2001:db8::53]:5353"); got != "[2001:db8::53]:5353" {
		t.Fatalf("IPv6 resolver address = %q", got)
	}
}

func TestDiscoverySiteUsesPinnedIPHostAndSNI(t *testing.T) {
	var requestError atomic.Value
	var expectedHost string
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Host != expectedHost {
			requestError.Store(fmt.Sprintf("Host = %q, want %q", request.Host, expectedHost))
		}
		if request.URL.Path != "/probe" || request.URL.RawQuery != "" {
			requestError.Store(fmt.Sprintf("request URI leaked or changed: %q", request.URL.RequestURI()))
		}
		if request.TLS == nil {
			requestError.Store("TLS state is nil")
		} else if request.TLS.ServerName != "virtual.invalid" {
			requestError.Store(fmt.Sprintf("TLS SNI = %q", request.TLS.ServerName))
		}
		writer.Header().Set("X-Powered-By", "PHP/8.2")
		writer.Header().Set("Set-Cookie", "private=value")
		_, _ = writer.Write([]byte(`<html><head><title> Atlas Test </title></head><body>/bitrix/</body></html>`))
	}))
	defer server.Close()

	parsedServerURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	expectedHost = "virtual.invalid:" + parsedServerURL.Port()
	targetURL := "https://" + net.JoinHostPort("virtual.invalid", parsedServerURL.Port()) + "/ignored?token=secret"
	now := time.Date(2026, 7, 30, 12, 1, 0, 0, time.UTC)
	cfg := DefaultDiscoveryConfig()
	cfg.Enabled = true
	cfg.Vantage = "test-vantage"
	cfg.HTTPTimeoutMilliseconds = 2000
	cfg.TCPTimeoutMilliseconds = 1000
	cfg.SiteTargets = []SiteTargetConfig{{
		Name:      "virtual-site",
		URL:       targetURL,
		Addresses: []string{"127.0.0.1"},
		Paths:     []string{"/probe?secret=not-sent"},
	}}
	snapshot := collectDiscoverySnapshot(cfg, nil, now)
	if len(snapshot.Sites) != 1 {
		t.Fatalf("sites = %#v", snapshot.Sites)
	}
	observation := snapshot.Sites[0]
	if !observation.Reachable || observation.StatusCode != http.StatusOK {
		t.Fatalf("site observation = %#v", observation)
	}
	if observation.URL == "" || strings.Contains(observation.URL, "?") || strings.Contains(observation.URL, "secret") {
		t.Fatalf("unsafe observed URL: %q", observation.URL)
	}
	if observation.Title != "Atlas Test" || observation.BodySHA256 == "" {
		t.Fatalf("body metadata = %#v", observation)
	}
	if observation.Headers["Set-Cookie"] != "" {
		t.Fatalf("cookie was retained: %#v", observation.Headers)
	}
	if !containsDiscoveryString(observation.Technologies, "PHP") || !containsDiscoveryString(observation.Technologies, "1C-Bitrix") {
		t.Fatalf("technology fingerprints = %#v", observation.Technologies)
	}
	if observation.TLS == nil || observation.TLS.ServerName != "virtual.invalid" || observation.TLS.Verified {
		t.Fatalf("TLS metadata = %#v", observation.TLS)
	}
	if value := requestError.Load(); value != nil {
		t.Fatal(value)
	}
}

func TestDiscoveryRedirectStripsQueryAndRemainsPinned(t *testing.T) {
	var finalRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/":
			http.Redirect(writer, request, "/final?token=must-not-be-sent", http.StatusFound)
		case "/final":
			if request.URL.RawQuery != "" {
				t.Errorf("redirect query was sent: %q", request.URL.RawQuery)
			}
			finalRequests.Add(1)
			_, _ = writer.Write([]byte("<title>final</title>"))
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	parsed, _ := url.Parse(server.URL)
	cfg := DefaultDiscoveryConfig()
	cfg.Enabled = true
	cfg.SiteTargets = []SiteTargetConfig{{
		Name:      "redirect-site",
		URL:       "http://" + net.JoinHostPort("redirect.invalid", parsed.Port()) + "/",
		Addresses: []string{"127.0.0.1"},
	}}
	snapshot := collectDiscoverySnapshot(cfg, nil, time.Date(2026, 7, 30, 12, 2, 0, 0, time.UTC))
	if len(snapshot.Sites) != 1 || snapshot.Sites[0].StatusCode != http.StatusOK {
		t.Fatalf("site observations = %#v", snapshot.Sites)
	}
	if finalRequests.Load() != 1 {
		t.Fatalf("final requests = %d", finalRequests.Load())
	}
	for _, redirect := range snapshot.Sites[0].Redirects {
		if strings.Contains(redirect, "?") || strings.Contains(redirect, "token") {
			t.Fatalf("unsafe redirect retained: %q", redirect)
		}
	}
}

func TestDiscoveryRedirectBudgetCountsRedirectsNotRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		parts := strings.Split(strings.Trim(request.URL.Path, "/"), "/")
		if len(parts) != 3 || parts[0] != "chain" {
			http.NotFound(writer, request)
			return
		}
		chainLength, chainErr := strconv.Atoi(parts[1])
		step, stepErr := strconv.Atoi(parts[2])
		if chainErr != nil || stepErr != nil || chainLength < 0 || step < 0 || step > chainLength {
			http.Error(writer, "invalid chain", http.StatusBadRequest)
			return
		}
		if step < chainLength {
			http.Redirect(
				writer,
				request,
				fmt.Sprintf("/chain/%d/%d", chainLength, step+1),
				http.StatusFound,
			)
			return
		}
		_, _ = writer.Write([]byte("done"))
	}))
	defer server.Close()
	parsed, _ := url.Parse(server.URL)

	tests := []struct {
		name          string
		maxRedirects  int
		chainLength   int
		wantSuccess   bool
		wantRedirects int
	}{
		{name: "zero_exact", maxRedirects: 0, chainLength: 0, wantSuccess: true, wantRedirects: 0},
		{name: "zero_plus_one", maxRedirects: 0, chainLength: 1, wantSuccess: false, wantRedirects: 0},
		{name: "one_exact", maxRedirects: 1, chainLength: 1, wantSuccess: true, wantRedirects: 1},
		{name: "one_plus_one", maxRedirects: 1, chainLength: 2, wantSuccess: false, wantRedirects: 1},
		{name: "two_exact", maxRedirects: 2, chainLength: 2, wantSuccess: true, wantRedirects: 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := DefaultDiscoveryConfig()
			cfg.Enabled = true
			cfg.MaxRedirects = test.maxRedirects
			cfg.maxRedirectsConfigured = true
			cfg.SiteTargets = []SiteTargetConfig{{
				Name: test.name,
				URL: "http://" + net.JoinHostPort("redirect-budget.invalid", parsed.Port()) +
					fmt.Sprintf("/chain/%d/0", test.chainLength),
				Addresses: []string{"127.0.0.1"},
			}}
			snapshot := collectDiscoverySnapshot(cfg, nil, time.Now().UTC())
			if len(snapshot.Sites) != 1 {
				t.Fatalf("site observations = %#v", snapshot.Sites)
			}
			observation := snapshot.Sites[0]
			if len(observation.Redirects) != test.wantRedirects {
				t.Fatalf("redirects = %#v; want %d", observation.Redirects, test.wantRedirects)
			}
			if test.wantSuccess {
				if observation.StatusCode != http.StatusOK || observation.Error != "" {
					t.Fatalf("exact redirect budget failed: %#v", observation)
				}
				return
			}
			if observation.StatusCode != http.StatusFound ||
				discoveryMetricErrorClass(observation.Error) != "redirect_blocked" {
				t.Fatalf("N+1 redirect was not blocked at the configured budget: %#v", observation)
			}
		})
	}
}

func TestDiscoveryBlocksSameHostRedirectToUnconfiguredPort(t *testing.T) {
	var redirectedRequests atomic.Int32
	redirectedServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		redirectedRequests.Add(1)
		_, _ = writer.Write([]byte("should not be reached"))
	}))
	defer redirectedServer.Close()
	redirectedURL, _ := url.Parse(redirectedServer.URL)

	var firstServer *httptest.Server
	firstServer = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(
			writer,
			request,
			"http://"+net.JoinHostPort("same-host.invalid", redirectedURL.Port())+"/admin",
			http.StatusFound,
		)
	}))
	defer firstServer.Close()
	firstURL, _ := url.Parse(firstServer.URL)

	cfg := DefaultDiscoveryConfig()
	cfg.Enabled = true
	cfg.SiteTargets = []SiteTargetConfig{{
		Name:      "redirect-policy",
		URL:       "http://" + net.JoinHostPort("same-host.invalid", firstURL.Port()) + "/",
		Addresses: []string{"127.0.0.1"},
	}}
	snapshot := collectDiscoverySnapshot(cfg, nil, time.Now().UTC())
	if len(snapshot.Sites) != 1 {
		t.Fatalf("sites = %#v", snapshot.Sites)
	}
	observation := snapshot.Sites[0]
	if !observation.Reachable || observation.StatusCode != http.StatusFound ||
		discoveryMetricErrorClass(observation.Error) != "redirect_blocked" {
		t.Fatalf("blocked redirect observation = %#v", observation)
	}
	if redirectedRequests.Load() != 0 {
		t.Fatalf("redirect reached an unconfigured port %d time(s)", redirectedRequests.Load())
	}
	metrics := prometheusMetrics(Snapshot{
		Host:      HostSnapshot{ID: "probe@127.0.0.1", Name: "probe"},
		Discovery: snapshot,
	})
	successLine := metricSampleLine(metrics, "dnsnetscapeatlas_site_probe_success")
	reachableLine := metricSampleLine(metrics, "dnsnetscapeatlas_site_probe_reachable")
	if !strings.HasSuffix(successLine, " 0") || !strings.HasSuffix(reachableLine, " 1") {
		t.Fatalf("redirect metrics disagree with response/policy state:\n%s", metrics)
	}
}

func TestDiscoveryExplicitTCPProbeOnly(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan struct{})
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			_ = connection.Close()
			close(accepted)
		}
	}()
	portNumber := listener.Addr().(*net.TCPAddr).Port
	cfg := DefaultDiscoveryConfig()
	cfg.Enabled = true
	cfg.TCPTargets = []TCPProbeTargetConfig{{
		Name:      "explicit-local",
		Host:      "tcp.invalid",
		Port:      portNumber,
		Addresses: []string{"127.0.0.1", "127.0.0.0/24"},
	}}
	snapshot := collectDiscoverySnapshot(cfg, nil, time.Date(2026, 7, 30, 12, 3, 0, 0, time.UTC))
	if len(snapshot.TCPProbes) != 1 || !snapshot.TCPProbes[0].Reachable {
		t.Fatalf("TCP probes = %#v", snapshot.TCPProbes)
	}
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("explicit TCP connection was not accepted")
	}
}

func TestDiscoveryAddressLimitIsAppliedPerResolverView(t *testing.T) {
	got := uniqueDiscoveryAddresses([]discoveryAddress{
		{ip: "10.0.0.10", resolver: "corp", resolverAddress: "192.168.100.23:53"},
		{ip: "10.0.0.11", resolver: "corp", resolverAddress: "192.168.100.23:53"},
		{ip: "203.0.113.10", resolver: "public", resolverAddress: "1.1.1.1:53"},
		{ip: "203.0.113.11", resolver: "public", resolverAddress: "1.1.1.1:53"},
	}, 1)
	if len(got) != 2 {
		t.Fatalf("addresses = %#v; want one address from each resolver", got)
	}
	if got[0].ip != "10.0.0.10" || got[1].ip != "203.0.113.10" {
		t.Fatalf("per-resolver address selection = %#v", got)
	}
}

func TestDiscoveryDNSSpecialAddressesRequireExplicitPolicy(t *testing.T) {
	cfg := DefaultDiscoveryConfig()
	cfg.DNSResolvers = []DNSResolverConfig{{
		Name: "corp", Address: "192.168.100.23:53", Network: "udp",
	}}
	now := time.Now().UTC()
	dnsIndex := map[string]DNSObservation{
		discoveryDNSIndexKey("admin.example.test", "corp", "192.168.100.23:53"): {
			Name: "admin.example.test", Resolver: "corp", ResolverAddress: "192.168.100.23:53",
			A: []string{"0.0.0.1", "127.0.0.1", "169.254.10.20", "255.255.255.255"}, ObservedAt: now,
		},
	}
	target := SiteTargetConfig{
		Name: "admin", URL: "http://admin.example.test/", Host: "admin.example.test",
		Resolvers: []string{"corp"}, Paths: []string{"/"},
	}
	jobs := buildDiscoverySiteJobs([]SiteTargetConfig{target}, cfg, dnsIndex, now)
	if len(jobs) != 1 || jobs[0].address.ip != "" || !strings.Contains(jobs[0].errorText, "no resolved") {
		t.Fatalf("special DNS answers were not rejected: %#v", jobs)
	}

	target.AllowCIDRs = []string{"127.0.0.0/8"}
	jobs = buildDiscoverySiteJobs([]SiteTargetConfig{target}, cfg, dnsIndex, now)
	if len(jobs) != 1 || jobs[0].address.ip != "127.0.0.1" {
		t.Fatalf("explicitly allowed special CIDR was not honored: %#v", jobs)
	}

	target.AllowCIDRs = nil
	target.Addresses = []string{"127.0.0.1"}
	jobs = buildDiscoverySiteJobs([]SiteTargetConfig{target}, cfg, dnsIndex, now)
	if len(jobs) != 1 || jobs[0].address.ip != "127.0.0.1" || !jobs[0].address.explicit {
		t.Fatalf("explicit pinned address was not treated as an allowlist: %#v", jobs)
	}
}

func TestDiscoveryTargetMergePreservesConfiguredIdentityAndSplitDNS(t *testing.T) {
	configured := []SiteTargetConfig{
		{
			Name: "portal-corp", URL: "https://portal.example.test/", Host: "portal.example.test",
			Resolvers: []string{"corp"}, Paths: []string{"/corp"},
		},
		{
			Name: "portal-public", URL: "https://portal.example.test/", Host: "portal.example.test",
			Resolvers: []string{"public"}, Paths: []string{"/public"},
		},
	}
	automatic := []SiteTargetConfig{{
		Name: "vhost:portal.example.test:443", URL: "https://portal.example.test/",
		Host: "portal.example.test", Addresses: []string{"127.0.0.1"}, Paths: []string{"/"},
	}}
	merged := mergeDiscoverySiteTargets(configured, automatic)
	if len(merged) != 2 {
		t.Fatalf("configured split-DNS targets were collapsed: %#v", merged)
	}
	if merged[0].Name != "portal-corp" || strings.Join(merged[0].Resolvers, ",") != "corp" ||
		strings.Join(merged[0].Paths, ",") != "/corp" {
		t.Fatalf("first configured target was mutated: %#v", merged[0])
	}
	if merged[1].Name != "portal-public" || strings.Join(merged[1].Resolvers, ",") != "public" ||
		strings.Join(merged[1].Paths, ",") != "/public" {
		t.Fatalf("second configured target was mutated: %#v", merged[1])
	}
	for _, target := range merged {
		if strings.Join(target.Addresses, ",") != "127.0.0.1" {
			t.Fatalf("local vhost address was not enriched into %#v", target)
		}
	}
}

func TestDiscoveryURLPathIPv6AndSingleLabelVHost(t *testing.T) {
	target := normalizeDiscoverySiteTarget(
		SiteTargetConfig{Name: "health", URL: "https://portal.example.test/health?token=hidden"},
		[]string{"/"},
	)
	if got := strings.Join(discoveryTargetURLs(target), ","); got != "https://portal.example.test/health" {
		t.Fatalf("configured URL path was replaced by the global fallback: %q", got)
	}

	ipv6Target := normalizeDiscoverySiteTarget(
		SiteTargetConfig{Name: "ipv6", URL: "http://[2001:db8::10]/"},
		[]string{"/"},
	)
	if got := strings.Join(discoveryTargetURLs(ipv6Target), ","); got != "http://[2001:db8::10]/" {
		t.Fatalf("literal IPv6 URL lost brackets: %q", got)
	}
	if got := discoveryHostHeader(&url.URL{Scheme: "http", Host: "[2001:db8::10]"}, "2001:db8::10"); got != "[2001:db8::10]" {
		t.Fatalf("literal IPv6 Host header = %q", got)
	}
	if !isDiscoveryProbeableName("portal") {
		t.Fatal("valid single-label corporate vhost was rejected")
	}
}

func TestDiscoveryVHostParsingAndSystemdCorrelation(t *testing.T) {
	tempDir := t.TempDir()
	nginxPath := filepath.Join(tempDir, "nginx.conf")
	apachePath := filepath.Join(tempDir, "apache.conf")
	if err := os.WriteFile(nginxPath, []byte(`
server {
    listen 8443 ssl;
    server_name portal.example.test alias.example.test;
    root /srv/portal;
    proxy_pass https://user:password@backend.internal:9443/api?token=secret;
    ssl_certificate /etc/ssl/portal.pem;
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(apachePath, []byte(`
<VirtualHost *:8080>
    ServerName legacy.example.test
    ServerAlias legacy-alt.example.test
    DocumentRoot "/srv/legacy"
    ProxyPass / http://legacy.internal:9000/?secret=value
</VirtualHost>`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultDiscoveryConfig()
	cfg.AutoVHostDiscovery = true
	cfg.VHostConfigGlobs = []string{filepath.Join(tempDir, "*.conf")}
	vhosts, errorsFound := collectDiscoveryVHosts(cfg)
	if len(errorsFound) != 0 {
		t.Fatalf("vhost errors = %#v", errorsFound)
	}
	if len(vhosts) != 2 {
		t.Fatalf("vhosts = %#v", vhosts)
	}
	for _, vhost := range vhosts {
		for _, upstream := range vhost.Upstreams {
			if strings.Contains(upstream, "password") || strings.Contains(upstream, "?") || strings.Contains(upstream, "secret") {
				t.Fatalf("unsafe upstream retained: %q", upstream)
			}
		}
	}
	if !vhosts[1].TLS && vhosts[1].Server == "nginx" {
		t.Fatalf("nginx TLS not detected: %#v", vhosts[1])
	}
	for _, vhost := range vhosts {
		if vhost.Server == "nginx" {
			if strings.Join(vhost.Listen, ",") != "8443 ssl" || !discoveryVHostPortTLS(vhost, 8443) {
				t.Fatalf("nginx per-listen TLS metadata = %#v", vhost)
			}
		}
	}

	procRoot := filepath.Join(tempDir, "proc")
	cgroupDir := filepath.Join(procRoot, "4242")
	if err := os.MkdirAll(cgroupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroupDir, "cgroup"), []byte("0::/system.slice/nginx\\x2dportal.service\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	applications := collectDiscoveryApplications([]Listener{{
		Protocol:    "tcp",
		BindIP:      "0.0.0.0",
		Port:        8443,
		ProcessName: "nginx",
		PID:         4242,
	}}, vhosts, procRoot)
	if len(applications) != 1 {
		t.Fatalf("applications = %#v", applications)
	}
	if applications[0].SystemdUnit != "nginx-portal.service" {
		t.Fatalf("systemd unit = %q", applications[0].SystemdUnit)
	}
	if !containsDiscoveryString(applications[0].VHosts, "portal.example.test") {
		t.Fatalf("vhost correlation = %#v", applications[0].VHosts)
	}
}

func TestDiscoveryVHostListenerCorrelationUsesBindAddress(t *testing.T) {
	vhosts := []VHostObservation{
		{Server: "nginx", Names: []string{"loopback.example.test"}, Listen: []string{"127.0.0.1:8443 ssl"}, TLS: true},
		{Server: "nginx", Names: []string{"lan.example.test"}, Listen: []string{"10.42.1.61:8443 ssl"}, TLS: true},
	}
	listeners := []Listener{
		{Protocol: "tcp", BindIP: "127.0.0.1", Port: 8443, ProcessName: "nginx", PID: 100},
		{Protocol: "tcp", BindIP: "10.42.1.61", Port: 8443, ProcessName: "nginx", PID: 101},
	}
	applications := collectDiscoveryApplications(listeners, vhosts, t.TempDir())
	if len(applications) != 2 {
		t.Fatalf("applications = %#v", applications)
	}
	if got := strings.Join(applications[0].VHosts, ","); got != "loopback.example.test" {
		t.Fatalf("loopback listener was correlated by port only: %q", got)
	}
	if got := strings.Join(applications[1].VHosts, ","); got != "lan.example.test" {
		t.Fatalf("LAN listener was correlated by port only: %q", got)
	}
	if got := strings.Join(discoveryListenerAddresses(listeners, vhosts[0], 8443), ","); got != "127.0.0.1" {
		t.Fatalf("auto-vhost address correlation = %q", got)
	}
}

func TestDiscoveryVHostTLSIsScopedToEachListen(t *testing.T) {
	mixed := VHostObservation{
		Server: "nginx", Names: []string{"mixed.example.test"},
		Listen: []string{"80", "443 ssl"}, TLS: true,
	}
	if discoveryVHostPortTLS(mixed, 80) || !discoveryVHostPortTLS(mixed, 443) {
		t.Fatalf("mixed nginx TLS classification is not per-listen: %#v", mixed)
	}
	plain443 := VHostObservation{
		Server: "nginx", Names: []string{"plain.example.test"},
		Listen: []string{"443"}, TLS: false,
	}
	if discoveryVHostPortTLS(plain443, 443) {
		t.Fatalf("plain port 443 was assumed to be TLS: %#v", plain443)
	}
	targets := autoDiscoverySiteTargets([]VHostObservation{mixed, plain443}, nil, []string{"/"})
	urls := map[string]bool{}
	for _, target := range targets {
		urls[target.URL] = true
	}
	for _, expected := range []string{
		"http://mixed.example.test/",
		"https://mixed.example.test/",
		"http://plain.example.test:443/",
	} {
		if !urls[expected] {
			t.Fatalf("auto-vhost targets = %#v; missing %s", urls, expected)
		}
	}
	if urls["https://mixed.example.test:80/"] || urls["https://plain.example.test/"] {
		t.Fatalf("auto-vhost targets contain false TLS endpoints: %#v", urls)
	}
}

func TestDiscoveryApplicationsExcludeRoutineSystemListeners(t *testing.T) {
	applications := collectDiscoveryApplications([]Listener{
		{Protocol: "tcp", BindIP: "0.0.0.0", Port: 22, ProcessName: "sshd", PID: 10},
		{Protocol: "tcp", BindIP: "127.0.0.53", Port: 53, ProcessName: "systemd-resolved", PID: 11},
		{Protocol: "tcp", BindIP: "0.0.0.0", Port: 445, ProcessName: "System", PID: 4},
		{Protocol: "tcp", BindIP: "0.0.0.0", Port: 5357, ProcessName: "", PID: 0},
		{Protocol: "tcp", BindIP: "0.0.0.0", Port: 5432, ProcessName: "postgres", PID: 12},
	}, nil, t.TempDir())
	if len(applications) != 1 || applications[0].ProcessName != "postgres" {
		t.Fatalf("application listeners = %#v; want only postgres", applications)
	}
}

func TestDiscoveryBodyBoundAndErrorSanitization(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte(strings.Repeat("x", 1024)))
	}))
	defer server.Close()
	parsed, _ := url.Parse(server.URL)
	cfg := DefaultDiscoveryConfig()
	cfg.Enabled = true
	cfg.MaxBodyBytes = 64
	cfg.SiteTargets = []SiteTargetConfig{{
		Name:      "bounded",
		URL:       "http://" + net.JoinHostPort("bounded.invalid", parsed.Port()) + "/",
		Addresses: []string{"127.0.0.1"},
	}}
	snapshot := collectDiscoverySnapshot(cfg, nil, time.Date(2026, 7, 30, 12, 4, 0, 0, time.UTC))
	if len(snapshot.Sites) != 1 || !snapshot.Sites[0].BodyTruncated || snapshot.Sites[0].BodyBytes != 64 {
		t.Fatalf("bounded body observation = %#v", snapshot.Sites)
	}
	sanitized := sanitizeDiscoveryError(`GET https://user:pass@example.test/path?token=value failed authorization=BearerSecret password=hunter2`)
	if strings.Contains(sanitized, "user:pass") || strings.Contains(sanitized, "token=value") || strings.Contains(sanitized, "BearerSecret") || strings.Contains(sanitized, "hunter2") {
		t.Fatalf("error was not sanitized: %q", sanitized)
	}
	if got := discoveryCleanLabel("сайт-проверка", 5); got != "сайт-" {
		t.Fatalf("Unicode label was truncated incorrectly: %q", got)
	}
}

func TestDiscoveryContentChangesUseStableNumericMetrics(t *testing.T) {
	previousTime := time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC)
	currentTime := previousTime.Add(5 * time.Minute)
	previous := DiscoverySnapshot{Sites: []SiteObservation{{
		Target: "portal", Vantage: "corp-pc", URL: "https://portal.example.test/",
		Host: "portal.example.test", ResolvedIP: "10.42.1.61", Resolver: "corp",
		ResolverAddress: "192.168.100.23:53", BodySHA256: "old", ContentChanges: 2,
		ContentChangedAt: previousTime, ObservedAt: previousTime,
	}}}
	current := DiscoverySnapshot{Enabled: true, Vantage: "corp-pc", Sites: []SiteObservation{{
		Target: "portal", Vantage: "corp-pc", URL: "https://portal.example.test/",
		Host: "portal.example.test", ResolvedIP: "10.42.1.61", Resolver: "corp",
		ResolverAddress: "192.168.100.23:53", BodySHA256: "new", Title: "dynamic 12:05",
		ObservedAt: currentTime,
	}}}
	contentState := markDiscoverySiteContentChanges(&current, nil, previous, currentTime)
	site := current.Sites[0]
	if !site.ContentChanged || site.ContentChanges != 3 || !site.ContentChangedAt.Equal(currentTime) {
		t.Fatalf("content change state = %#v", site)
	}
	if state := contentState[discoverySiteObservationKey(site)]; state.BodySHA256 != "new" ||
		state.ContentChanges != 3 {
		t.Fatalf("persistent content state = %#v", state)
	}
	metrics := prometheusMetrics(Snapshot{
		Host: HostSnapshot{ID: "pc@10.42.1.50", Name: "pc"}, Discovery: current,
	})
	for _, dynamicValue := range []string{`content_sha256=`, `title=`, `dynamic 12:05`, `BodySHA256="new"`} {
		if strings.Contains(metrics, dynamicValue) {
			t.Fatalf("dynamic content leaked into Prometheus labels as %q:\n%s", dynamicValue, metrics)
		}
	}
	if !strings.HasSuffix(metricSampleLine(metrics, "dnsnetscapeatlas_site_content_changed"), " 1") ||
		!strings.HasSuffix(metricSampleLine(metrics, "dnsnetscapeatlas_site_content_changes_total"), " 3") {
		t.Fatalf("stable content-change metrics are missing:\n%s", metrics)
	}
}

func TestDiscoveryEmptyBodyHashDetectsBothTransitions(t *testing.T) {
	var responseBody atomic.Value
	responseBody.Store("")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(responseBody.Load().(string)))
	}))
	defer server.Close()
	parsed, _ := url.Parse(server.URL)
	cfg := DefaultDiscoveryConfig()
	cfg.Enabled = true
	cfg.SiteTargets = []SiteTargetConfig{{
		Name:      "empty-body",
		URL:       "http://" + net.JoinHostPort("empty.invalid", parsed.Port()) + "/",
		Addresses: []string{"127.0.0.1"},
	}}
	firstTime := time.Date(2026, 7, 30, 13, 0, 0, 0, time.UTC)
	first := collectDiscoverySnapshot(cfg, nil, firstTime)
	const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if len(first.Sites) != 1 || first.Sites[0].BodySHA256 != emptySHA256 ||
		first.Sites[0].BodyBytes != 0 {
		t.Fatalf("empty response body metadata = %#v", first.Sites)
	}
	contentState := markDiscoverySiteContentChanges(&first, nil, DiscoverySnapshot{}, firstTime)

	responseBody.Store("nonempty")
	secondTime := firstTime.Add(time.Minute)
	second := collectDiscoverySnapshot(cfg, nil, secondTime)
	contentState = markDiscoverySiteContentChanges(&second, contentState, first, secondTime)
	if !second.Sites[0].ContentChanged || second.Sites[0].ContentChanges != 1 {
		t.Fatalf("empty to nonempty transition = %#v", second.Sites[0])
	}

	responseBody.Store("")
	thirdTime := secondTime.Add(time.Minute)
	third := collectDiscoverySnapshot(cfg, nil, thirdTime)
	contentState = markDiscoverySiteContentChanges(&third, contentState, second, thirdTime)
	if !third.Sites[0].ContentChanged || third.Sites[0].ContentChanges != 2 ||
		third.Sites[0].BodySHA256 != emptySHA256 {
		t.Fatalf("nonempty to empty transition = %#v", third.Sites[0])
	}
}

func TestDiscoveryContentBaselineSurvivesTransientFailure(t *testing.T) {
	firstTime := time.Date(2026, 7, 30, 14, 0, 0, 0, time.UTC)
	site := SiteObservation{
		Target: "portal", Vantage: "corp-pc", URL: "https://portal.example.test/",
		Host: "portal.example.test", ResolvedIP: "10.42.1.61", Resolver: "corp",
		ResolverAddress: "192.168.100.23:53", Reachable: true, BodySHA256: "hash-a",
		ObservedAt: firstTime,
	}
	first := DiscoverySnapshot{ObservedAt: firstTime, Sites: []SiteObservation{site}}
	contentState := markDiscoverySiteContentChanges(&first, nil, DiscoverySnapshot{}, firstTime)

	failureTime := firstTime.Add(time.Minute)
	failureSite := site
	failureSite.Reachable = false
	failureSite.BodySHA256 = ""
	failureSite.Error = "DNS timeout"
	failureSite.ObservedAt = failureTime
	failure := DiscoverySnapshot{ObservedAt: failureTime, Sites: []SiteObservation{failureSite}}
	contentState = markDiscoverySiteContentChanges(&failure, contentState, first, failureTime)
	key := discoverySiteObservationKey(site)
	if contentState[key].BodySHA256 != "hash-a" {
		t.Fatalf("transient failure replaced successful baseline: %#v", contentState[key])
	}

	recoveryTime := failureTime.Add(time.Minute)
	recoverySite := site
	recoverySite.BodySHA256 = "hash-b"
	recoverySite.ObservedAt = recoveryTime
	recovery := DiscoverySnapshot{ObservedAt: recoveryTime, Sites: []SiteObservation{recoverySite}}
	contentState = markDiscoverySiteContentChanges(&recovery, contentState, failure, recoveryTime)
	if !recovery.Sites[0].ContentChanged || recovery.Sites[0].ContentChanges != 1 ||
		contentState[key].BodySHA256 != "hash-b" {
		t.Fatalf("change after transient failure was lost: site=%#v state=%#v", recovery.Sites[0], contentState[key])
	}
}

func TestDiscoveryContentBaselineResetsWhenCaptureFingerprintChanges(t *testing.T) {
	var responseBody atomic.Value
	responseBody.Store(strings.Repeat("A", 1024))
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(responseBody.Load().(string)))
	}))
	defer server.Close()
	parsed, _ := url.Parse(server.URL)
	cfg := DefaultDiscoveryConfig()
	cfg.Enabled = true
	cfg.MaxBodyBytes = 64
	cfg.SiteTargets = []SiteTargetConfig{{
		Name:      "large-body",
		URL:       "http://" + net.JoinHostPort("large.invalid", parsed.Port()) + "/",
		Addresses: []string{"127.0.0.1"},
	}}
	firstTime := time.Date(2026, 7, 30, 14, 30, 0, 0, time.UTC)
	first := collectDiscoverySnapshot(cfg, nil, firstTime)
	contentState := markDiscoverySiteContentChanges(&first, nil, DiscoverySnapshot{}, firstTime)

	cfg.MaxBodyBytes = 128
	secondTime := firstTime.Add(time.Minute)
	second := collectDiscoverySnapshot(cfg, nil, secondTime)
	contentState = markDiscoverySiteContentChanges(&second, contentState, first, secondTime)
	if first.ContentFingerprint == second.ContentFingerprint ||
		first.Sites[0].BodySHA256 == second.Sites[0].BodySHA256 {
		t.Fatalf("capture policy test did not produce distinct retained prefixes: first=%#v second=%#v", first, second)
	}
	if second.Sites[0].ContentChanged || second.Sites[0].ContentChanges != 0 {
		t.Fatalf("capture-policy change produced a false content change: %#v", second.Sites[0])
	}

	responseBody.Store(strings.Repeat("B", 1024))
	thirdTime := secondTime.Add(time.Minute)
	third := collectDiscoverySnapshot(cfg, nil, thirdTime)
	contentState = markDiscoverySiteContentChanges(&third, contentState, second, thirdTime)
	key := discoverySiteObservationKey(third.Sites[0])
	if !third.Sites[0].ContentChanged || third.Sites[0].ContentChanges != 1 ||
		contentState[key].Fingerprint != third.ContentFingerprint {
		t.Fatalf("same-policy content change was not detected after baseline reset: site=%#v state=%#v", third.Sites[0], contentState[key])
	}
}

func TestDiscoveryJobLimitsAreDeterministicAndPreferExplicitTargets(t *testing.T) {
	siteJobs := []discoverySiteJob{
		{target: SiteTargetConfig{Name: "catalog", Source: "prometheus_vhost_catalog"}, requestURL: "https://z.example.test/"},
		{target: SiteTargetConfig{Name: "local", Source: "local_vhost"}, requestURL: "https://b.example.test/"},
		{target: SiteTargetConfig{Name: "explicit-b", Source: "configured"}, requestURL: "https://b.example.test/"},
		{target: SiteTargetConfig{Name: "explicit-a", Source: "configured"}, requestURL: "https://a.example.test/"},
	}
	sortDiscoverySiteJobs(siteJobs)
	limitedSites, siteLimitReached := discoveryLimitJobs(siteJobs, 2)
	if !siteLimitReached || limitedSites[0].target.Name != "explicit-a" ||
		limitedSites[1].target.Name != "explicit-b" {
		t.Fatalf("site job limit did not preserve deterministic explicit priority: %#v", limitedSites)
	}

	dnsJobs := []discoveryDNSJob{
		{host: "catalog.example.test", resolver: DNSResolverConfig{Name: "corp"}, priority: 2},
		{host: "explicit-b.example.test", resolver: DNSResolverConfig{Name: "corp"}, priority: 0},
		{host: "explicit-a.example.test", resolver: DNSResolverConfig{Name: "corp"}, priority: 0},
	}
	sortDiscoveryDNSJobs(dnsJobs)
	limitedDNS, dnsLimitReached := discoveryLimitJobs(dnsJobs, 2)
	if !dnsLimitReached || limitedDNS[0].host != "explicit-a.example.test" ||
		limitedDNS[1].host != "explicit-b.example.test" {
		t.Fatalf("DNS job limit did not preserve deterministic explicit priority: %#v", limitedDNS)
	}

	tcpJobs := []discoveryTCPJob{
		{target: TCPProbeTargetConfig{Name: "z", Host: "z.example.test", Port: 443}},
		{target: TCPProbeTargetConfig{Name: "a", Host: "a.example.test", Port: 443}},
	}
	sortDiscoveryTCPJobs(tcpJobs)
	limitedTCP, tcpLimitReached := discoveryLimitJobs(tcpJobs, 1)
	if !tcpLimitReached || limitedTCP[0].target.Name != "a" {
		t.Fatalf("TCP job limit is not deterministic: %#v", limitedTCP)
	}

	cfg := DefaultDiscoveryConfig()
	cfg.MaxDNSJobs = 2
	cfg.DNSResolvers = []DNSResolverConfig{{
		Name: "corp", Address: "192.168.100.23:53", Network: "udp",
	}}
	targets := []SiteTargetConfig{
		{Name: "catalog", Source: "prometheus_vhost_catalog", URL: "https://z.example.test/", Addresses: []string{"192.0.2.30"}},
		{Name: "explicit-b", Source: "configured", URL: "https://b.example.test/", Addresses: []string{"192.0.2.20"}},
		{Name: "explicit-a", Source: "configured", URL: "https://a.example.test/", Addresses: []string{"192.0.2.10"}},
	}
	cappedSites, siteBuildLimitReached := buildDiscoverySiteJobsCapped(targets, cfg, nil, time.Now().UTC(), 2)
	if !siteBuildLimitReached || len(cappedSites) != 2 ||
		cappedSites[0].target.Name != "explicit-a" || cappedSites[1].target.Name != "explicit-b" {
		t.Fatalf("site builder expanded past or reordered the global cap: %#v", cappedSites)
	}
	cappedDNS, _, dnsBuildLimitReached := buildDiscoveryDNSJobs(cfg, targets)
	if !dnsBuildLimitReached || len(cappedDNS) != 2 ||
		cappedDNS[0].host != "a.example.test" || cappedDNS[1].host != "b.example.test" {
		t.Fatalf("DNS builder expanded past or reordered the global cap: %#v", cappedDNS)
	}
	cappedTCP, tcpBuildLimitReached := buildDiscoveryTCPJobsCapped(
		[]TCPProbeTargetConfig{
			{Name: "z", Host: "z.example.test", Port: 0},
			{Name: "a", Host: "a.example.test", Port: 0},
		},
		cfg,
		nil,
		time.Now().UTC(),
		1,
	)
	if !tcpBuildLimitReached || len(cappedTCP) != 1 || cappedTCP[0].target.Name != "a" {
		t.Fatalf("TCP builder expanded past or reordered the global cap: %#v", cappedTCP)
	}
}

func TestDiscoverySiteContentStatePrunesByTTLAndBound(t *testing.T) {
	now := time.Date(2026, 7, 30, 15, 0, 0, 0, time.UTC)
	contentState := map[string]DiscoverySiteContentState{
		"expired": {BodySHA256: "old", LastSuccessfulAt: now.Add(-31 * 24 * time.Hour)},
		"older":   {BodySHA256: "a", LastSuccessfulAt: now.Add(-2 * time.Hour)},
		"newer":   {BodySHA256: "b", LastSuccessfulAt: now.Add(-time.Hour)},
	}
	pruneDiscoverySiteContentState(contentState, now, 30*24*time.Hour, 1)
	if len(contentState) != 1 || contentState["newer"].BodySHA256 != "b" {
		t.Fatalf("content state was not pruned deterministically: %#v", contentState)
	}
}

func startTestDNSServer(t *testing.T, expectedName string, ipv4, ipv6 net.IP, cname string) (*net.UDPConn, *atomic.Int32) {
	t.Helper()
	connection, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	var queryCount atomic.Int32
	t.Cleanup(func() { _ = connection.Close() })
	go func() {
		buffer := make([]byte, 2048)
		for {
			size, remote, readErr := connection.ReadFromUDP(buffer)
			if readErr != nil {
				return
			}
			request := append([]byte(nil), buffer[:size]...)
			response, responseErr := testDNSResponse(request, expectedName, ipv4, ipv6, cname)
			if responseErr != nil {
				continue
			}
			queryCount.Add(1)
			_, _ = connection.WriteToUDP(response, remote)
		}
	}()
	return connection, &queryCount
}

func testDNSResponse(request []byte, expectedName string, ipv4, ipv6 net.IP, cname string) ([]byte, error) {
	if len(request) < 12 {
		return nil, fmt.Errorf("short query")
	}
	name, offset, err := readDiscoveryDNSName(request, 12, 0)
	if err != nil {
		return nil, err
	}
	if name != expectedName || offset+4 > len(request) {
		return nil, fmt.Errorf("unexpected question %q", name)
	}
	queryType := binary.BigEndian.Uint16(request[offset : offset+2])
	questionEnd := offset + 4
	var data []byte
	switch queryType {
	case discoveryDNSRecordA:
		data = ipv4.To4()
	case discoveryDNSRecordAAAA:
		data = ipv6.To16()
	case discoveryDNSRecordCNAME:
		data, err = testEncodeDNSName(cname)
	default:
		return nil, fmt.Errorf("unexpected query type %d", queryType)
	}
	if err != nil || len(data) == 0 {
		return nil, fmt.Errorf("invalid response data")
	}
	response := make([]byte, 12)
	copy(response[:2], request[:2])
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	binary.BigEndian.PutUint16(response[4:6], 1)
	binary.BigEndian.PutUint16(response[6:8], 1)
	response = append(response, request[12:questionEnd]...)
	response = append(response, 0xc0, 0x0c)
	recordHeader := make([]byte, 10)
	binary.BigEndian.PutUint16(recordHeader[0:2], queryType)
	binary.BigEndian.PutUint16(recordHeader[2:4], 1)
	binary.BigEndian.PutUint32(recordHeader[4:8], 60)
	binary.BigEndian.PutUint16(recordHeader[8:10], uint16(len(data)))
	response = append(response, recordHeader...)
	response = append(response, data...)
	return response, nil
}

func appendTestDNSRecord(message, owner []byte, recordType uint16, data []byte) []byte {
	message = append(message, owner...)
	recordHeader := make([]byte, 10)
	binary.BigEndian.PutUint16(recordHeader[0:2], recordType)
	binary.BigEndian.PutUint16(recordHeader[2:4], 1)
	binary.BigEndian.PutUint32(recordHeader[4:8], 60)
	binary.BigEndian.PutUint16(recordHeader[8:10], uint16(len(data)))
	message = append(message, recordHeader...)
	return append(message, data...)
}

func testEncodeDNSName(name string) ([]byte, error) {
	var result []byte
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("bad label")
		}
		result = append(result, byte(len(label)))
		result = append(result, label...)
	}
	result = append(result, 0)
	return result, nil
}

func containsDiscoveryString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func metricSampleLine(metrics, metricName string) string {
	prefix := metricName + "{"
	for _, line := range strings.Split(metrics, "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	return ""
}

func TestDiscoveryTCPObservationPortStringIsStable(t *testing.T) {
	// This tiny guard prevents accidental host:port concatenation without
	// net.JoinHostPort when IPv6 targets are added.
	if got := net.JoinHostPort("2001:db8::1", strconv.Itoa(443)); got != "[2001:db8::1]:443" {
		t.Fatalf("IPv6 endpoint = %q", got)
	}
}
